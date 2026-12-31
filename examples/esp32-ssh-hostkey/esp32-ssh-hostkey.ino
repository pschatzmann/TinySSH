/**
 * @file esp32-ssh-hostkey.ino
 * @brief SSH server that keeps its host key in the flash memory of an ESP32.
 *
 * The key is created at the first start. Compare the fingerprint in the Serial Monitor with
 * the one that ssh displays when you connect for the first time.
 */
#include <Preferences.h>
#include <WiFi.h>
#include "TinySSHServer.h"

const char* ssid = "ssid";
const char* password = "pwd";

WiFiServer wifi(22);
TinySSHServer<WiFiServer, WiFiClient> server(wifi);

bool setupHostKey() {
  Preferences preferences;
  uint8_t seed[32];
  preferences.begin("tinyssh", false);
  bool ok = preferences.getBytesLength("hostkey") == sizeof(seed);
  if (ok) {
    preferences.getBytes("hostkey", seed, sizeof(seed));
    server.setHostKey(seed);
  } else {
    // WiFi must be active: the random generator needs it
    ok = server.createHostKey(seed) &&
         preferences.putBytes("hostkey", seed, sizeof(seed)) == sizeof(seed);
  }
  preferences.end();
  return ok;
}

void setup() {
  Serial.begin(115200);
  WiFi.begin(ssid, password);
  while (WiFi.status() != WL_CONNECTED) {
    delay(100);
  }
  if (!setupHostKey()) {
    Serial.println("The host key could not be stored");
  }
  server.addUser("admin", "change-me");
  if (server.begin()) {
    Serial.print("Host key: ");
    Serial.println(server.hostKeyFingerprint());
    Serial.print("Connect with: ssh admin@");
    Serial.println(WiFi.localIP());
  }
}

void loop() { server.processCommand(); }
