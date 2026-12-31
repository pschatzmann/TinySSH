/**
 * @file wifi-ssh-client.ino
 * @brief SSH client with WiFi: executes commands on a server and prints the output.
 *
 * The server must have an ed25519 host key. Print its fingerprint on the server with:
 * ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub
 */
#include <WiFi.h>  // ESP8266: use ESP8266WiFi.h
#include "TinySSHClient.h"

const char* ssid = "ssid";
const char* password = "pwd";

const char* ssh_host = "192.168.1.10";
const char* ssh_user = "user";
const char* ssh_password = "password";
const char* ssh_host_key = "SHA256:replace-with-the-fingerprint-of-the-server";

WiFiClient wifi;
TinySSHClient client(wifi);

void login() {
  WiFi.begin(ssid, password);
  Serial.println("Connecting to WiFi...");
  while (WiFi.status() != WL_CONNECTED) {
    delay(100);
  }
}

void setup() {
  Serial.begin(115200);
  // setup logger
  TinySSHLogger.begin(Serial, TinySSHLogLevel::Info);
  login();

  if (!client.setHostKey(ssh_host_key)) {
    Serial.println("The fingerprint is not valid");
  }
  if (!client.connect(ssh_host, 22, ssh_user, ssh_password)) {
    Serial.print("Connection failed: ");
    Serial.println(client.errorText());
    Serial.print("Host key of the server: ");
    Serial.println(client.hostKeyFingerprint());
    return;
  }

  // Variant 1: print the output and get the exit status
  int status = client.execute("uname -a", Serial);
  Serial.print("Exit status: ");
  Serial.println(status);

  // Variant 2: use the client like any other Arduino Client
  if (client.execute("sort")) {
    client.println("pear");
    client.println("apple");
    client.sendEof();
    while (client.connected()) {
      while (client.available() > 0) Serial.write((uint8_t)client.read());
      delay(1);
    }
  }
  client.stop();
}

void loop() {}
