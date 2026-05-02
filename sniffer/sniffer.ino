/*
 * ESP8266 Wi-Fi Sniffer Demo
 * ---------------------------
 * Demonstrates every promiscuous-mode API exposed by the ESP8266 NONOS SDK:
 *   - wifi_set_opmode()
 *   - wifi_set_channel() / wifi_get_channel()
 *   - wifi_promiscuous_enable()
 *   - wifi_set_promiscuous_rx_cb()
 *
 * What it does:
 *   - Channel-hops across 2.4 GHz channels 1-13
 *   - Captures management frames (probe requests, beacons, probe responses)
 *   - Captures control + data frame headers
 *   - Extracts SSIDs from probe requests (the "what networks have you joined" leak)
 *   - Tracks unique MACs with RSSI, channel, frame counts, last-seen
 *   - Flags MAC randomization (locally-administered bit)
 *   - Prints a periodic table to Serial
 *
 * Hardware: any ESP8266 board (NodeMCU, Wemos D1 mini, ESP-12, etc.)
 * Toolchain: Arduino IDE with the ESP8266 core installed
 */

#include <ESP8266WiFi.h>

extern "C" {
  #include "user_interface.h"
}

// ============ Configuration ============
#define MAX_TRACKED_DEVICES   80
#define CHANNEL_HOP_MS        400      // dwell time per channel
#define REPORT_INTERVAL_MS    10000    // how often to dump the table
#define MIN_CHANNEL           1
#define MAX_CHANNEL           13
#define SERIAL_BAUD           115200

// ============ 802.11 Frame Structures ============
// RxControl is the 12-byte header the SDK prepends to every captured frame.
struct RxControl {
  signed   rssi:8;
  unsigned rate:4;
  unsigned is_group:1;
  unsigned :1;
  unsigned sig_mode:2;
  unsigned legacy_length:12;
  unsigned damatch0:1;
  unsigned damatch1:1;
  unsigned bssidmatch0:1;
  unsigned bssidmatch1:1;
  unsigned MCS:7;
  unsigned CWB:1;
  unsigned HT_length:16;
  unsigned Smoothing:1;
  unsigned Not_Sounding:1;
  unsigned :1;
  unsigned Aggregation:1;
  unsigned STBC:2;
  unsigned FEC_CODING:1;
  unsigned SGI:1;
  unsigned rxend_state:8;
  unsigned ampdu_cnt:8;
  unsigned channel:4;
  unsigned :12;
};

// 802.11 MAC header (24 bytes for management/data frames)
struct WifiMacHeader {
  uint16_t frame_ctrl;
  uint16_t duration;
  uint8_t  addr1[6];   // RA / DA
  uint8_t  addr2[6];   // TA / SA
  uint8_t  addr3[6];   // BSSID
  uint16_t seq_ctrl;
};

// Frame Control field decoding
#define FRAME_TYPE(fc)     (((fc) & 0x0C) >> 2)
#define FRAME_SUBTYPE(fc)  (((fc) & 0xF0) >> 4)

#define TYPE_MGMT  0
#define TYPE_CTRL  1
#define TYPE_DATA  2

#define SUBTYPE_ASSOC_REQ   0x00
#define SUBTYPE_ASSOC_RESP  0x01
#define SUBTYPE_PROBE_REQ   0x04
#define SUBTYPE_PROBE_RESP  0x05
#define SUBTYPE_BEACON      0x08
#define SUBTYPE_AUTH        0x0B
#define SUBTYPE_DEAUTH      0x0C

// ============ Tracking State ============
struct Device {
  uint8_t  mac[6];
  int8_t   rssi_max;
  int8_t   rssi_last;
  uint8_t  channel;
  uint32_t frame_count;
  uint32_t last_seen_ms;
  char     ssid[33];   // SSID seen (from probe req or beacon)
  bool     is_ap;      // saw it as a beacon source
};

Device  devices[MAX_TRACKED_DEVICES];
uint16_t device_count = 0;

uint32_t total_frames    = 0;
uint32_t mgmt_frames     = 0;
uint32_t ctrl_frames     = 0;
uint32_t data_frames     = 0;
uint32_t probe_requests  = 0;
uint32_t beacons         = 0;
uint32_t deauths         = 0;

uint8_t  current_channel = MIN_CHANNEL;
uint32_t last_hop_ms     = 0;
uint32_t last_report_ms  = 0;

// ============ Helpers ============
String macToStr(const uint8_t* mac) {
  char buf[18];
  snprintf(buf, sizeof(buf), "%02X:%02X:%02X:%02X:%02X:%02X",
           mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
  return String(buf);
}

// Bit 1 of the first octet = locally administered.
// If set, the MAC is almost certainly randomized (iOS/Android privacy MACs).
bool isRandomized(const uint8_t* mac) {
  return (mac[0] & 0x02) != 0;
}

bool isBroadcastOrZero(const uint8_t* mac) {
  if (mac[0] == 0xFF && mac[1] == 0xFF && mac[2] == 0xFF) return true;
  if (mac[0] == 0 && mac[1] == 0 && mac[2] == 0 &&
      mac[3] == 0 && mac[4] == 0 && mac[5] == 0) return true;
  return false;
}

int findDevice(const uint8_t* mac) {
  for (uint16_t i = 0; i < device_count; i++) {
    if (memcmp(devices[i].mac, mac, 6) == 0) return i;
  }
  return -1;
}

void trackDevice(const uint8_t* mac, int8_t rssi, uint8_t channel,
                 const char* ssid, bool is_ap) {
  if (isBroadcastOrZero(mac)) return;

  int idx = findDevice(mac);
  if (idx < 0) {
    if (device_count >= MAX_TRACKED_DEVICES) return;
    idx = device_count++;
    memcpy(devices[idx].mac, mac, 6);
    devices[idx].rssi_max    = rssi;
    devices[idx].frame_count = 0;
    devices[idx].ssid[0]     = '\0';
    devices[idx].is_ap       = false;
  }
  Device& d = devices[idx];
  d.rssi_last = rssi;
  if (rssi > d.rssi_max) d.rssi_max = rssi;
  d.channel = channel;
  d.frame_count++;
  d.last_seen_ms = millis();
  if (is_ap) d.is_ap = true;
  if (ssid && ssid[0] && d.ssid[0] == '\0') {
    strncpy(d.ssid, ssid, 32);
    d.ssid[32] = '\0';
  }
}

// Walk the 802.11 tagged-parameter list looking for the SSID element (tag 0).
bool extractSSID(const uint8_t* body, int body_len, char* out, int out_size) {
  int pos = 0;
  while (pos + 2 <= body_len) {
    uint8_t tag = body[pos];
    uint8_t len = body[pos + 1];
    if (pos + 2 + len > body_len) return false;
    if (tag == 0) {  // SSID element
      int copy = (len < out_size - 1) ? len : out_size - 1;
      memcpy(out, body + pos + 2, copy);
      out[copy] = '\0';
      // Filter out non-printable garbage
      for (int i = 0; i < copy; i++) {
        if (out[i] < 0x20 || out[i] > 0x7E) { out[i] = '?'; }
      }
      return true;
    }
    pos += 2 + len;
  }
  return false;
}

// ============ Promiscuous Callback ============
// Called by the SDK for every frame seen on the current channel.
// `len` indicates which struct flavor we got:
//   12  -> RxControl only (RSSI report, no frame body)
//   60  -> RxControl + 36-byte header (control/data frames, header only)
//   128 -> RxControl + full mgmt frame body up to ~112 bytes
void ICACHE_RAM_ATTR promiscCallback(uint8_t* buf, uint16_t len) {
  total_frames++;
  if (len < 12) return;

  RxControl* rx = (RxControl*)buf;
  int8_t   rssi    = rx->rssi;
  uint8_t  channel = rx->channel;

  if (len < 12 + 24) return;  // need at least a MAC header

  uint8_t* frame = buf + 12;
  WifiMacHeader* hdr = (WifiMacHeader*)frame;
  uint8_t ftype    = FRAME_TYPE(hdr->frame_ctrl);
  uint8_t fsubtype = FRAME_SUBTYPE(hdr->frame_ctrl);

  // For management frames the SDK gives us the full body when len == 128.
  bool full_body  = (len == 128);
  uint8_t* body   = frame + 24;
  int      blen   = full_body ? (112 - 24) : 0;  // ~88 bytes of tagged params + fixed body

  char ssid[33] = {0};

  switch (ftype) {
    case TYPE_MGMT: {
      mgmt_frames++;

      if (fsubtype == SUBTYPE_PROBE_REQ) {
        probe_requests++;
        // Probe req has no fixed body — tagged params start immediately.
        if (blen > 0) extractSSID(body, blen, ssid, sizeof(ssid));
        trackDevice(hdr->addr2, rssi, channel, ssid, false);

      } else if (fsubtype == SUBTYPE_BEACON || fsubtype == SUBTYPE_PROBE_RESP) {
        beacons++;
        // 12-byte fixed body (timestamp + interval + cap), then tagged params.
        if (blen > 12) extractSSID(body + 12, blen - 12, ssid, sizeof(ssid));
        trackDevice(hdr->addr2, rssi, channel, ssid, true);

      } else if (fsubtype == SUBTYPE_DEAUTH) {
        deauths++;
        trackDevice(hdr->addr2, rssi, channel, nullptr, false);

      } else {
        trackDevice(hdr->addr2, rssi, channel, nullptr, false);
      }
      break;
    }

    case TYPE_CTRL:
      ctrl_frames++;
      // Control frames often only carry addr1 (receiver).
      trackDevice(hdr->addr1, rssi, channel, nullptr, false);
      break;

    case TYPE_DATA:
      data_frames++;
      // addr2 = transmitter; useful for spotting associated stations.
      trackDevice(hdr->addr2, rssi, channel, nullptr, false);
      break;
  }
}

// ============ Reporting ============
void printReport() {
  Serial.println();
  Serial.println(F("=========================================================="));
  Serial.print  (F("Uptime: "));         Serial.print(millis() / 1000); Serial.println(F("s"));
  Serial.print  (F("Total frames: "));   Serial.println(total_frames);
  Serial.print  (F("  Mgmt: "));         Serial.print(mgmt_frames);
  Serial.print  (F("  (probes: "));      Serial.print(probe_requests);
  Serial.print  (F(", beacons: "));      Serial.print(beacons);
  Serial.print  (F(", deauths: "));      Serial.print(deauths); Serial.println(F(")"));
  Serial.print  (F("  Ctrl: "));         Serial.println(ctrl_frames);
  Serial.print  (F("  Data: "));         Serial.println(data_frames);
  Serial.print  (F("Tracked devices: ")); Serial.println(device_count);
  Serial.println(F("----------------------------------------------------------"));
  Serial.println(F("MAC                RSSI  CH  Type  Frames  SSID"));

  uint32_t now = millis();
  for (uint16_t i = 0; i < device_count; i++) {
    Device& d = devices[i];
    Serial.print(macToStr(d.mac));   Serial.print(F("  "));
    if (d.rssi_last > -10) Serial.print(' ');
    Serial.print(d.rssi_last);       Serial.print(F("  "));
    if (d.channel < 10) Serial.print(' ');
    Serial.print(d.channel);         Serial.print(F("  "));
    if (d.is_ap)             Serial.print(F("AP   "));
    else if (isRandomized(d.mac)) Serial.print(F("RND  "));
    else                     Serial.print(F("STA  "));
    Serial.print(F("  "));
    Serial.print(d.frame_count);     Serial.print(F("    "));
    if (d.ssid[0]) Serial.print(d.ssid);
    Serial.println();
  }
  Serial.println(F("=========================================================="));
}

// ============ Setup / Loop ============
void setup() {
  Serial.begin(SERIAL_BAUD);
  delay(200);
  Serial.println();
  Serial.println(F("ESP8266 Wi-Fi Sniffer starting..."));

  // Make sure we are not connected to anything.
  WiFi.disconnect();
  delay(50);

  // Required boot sequence for promiscuous mode:
  wifi_set_opmode(STATION_MODE);
  wifi_set_channel(current_channel);
  wifi_promiscuous_enable(0);                   // disable while we attach the cb
  wifi_set_promiscuous_rx_cb(promiscCallback);  // register our handler
  wifi_promiscuous_enable(1);                   // turn on monitor mode

  Serial.print(F("Promiscuous mode active. Hopping channels "));
  Serial.print(MIN_CHANNEL); Serial.print(F("-")); Serial.println(MAX_CHANNEL);
  Serial.print(F("Channel dwell: "));   Serial.print(CHANNEL_HOP_MS);   Serial.println(F(" ms"));
  Serial.print(F("Report every: "));    Serial.print(REPORT_INTERVAL_MS); Serial.println(F(" ms"));
}

void loop() {
  uint32_t now = millis();

  // Channel hop
  if (now - last_hop_ms >= CHANNEL_HOP_MS) {
    last_hop_ms = now;
    current_channel++;
    if (current_channel > MAX_CHANNEL) current_channel = MIN_CHANNEL;
    wifi_set_channel(current_channel);
  }

  // Periodic dump
  if (now - last_report_ms >= REPORT_INTERVAL_MS) {
    last_report_ms = now;
    printReport();
  }

  delay(1);  // yield to the RTOS so the radio actually runs
}
