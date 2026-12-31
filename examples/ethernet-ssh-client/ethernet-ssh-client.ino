/**
 * @file ethernet-ssh-client.ino
 * @brief SSH client with Ethernet: executes a command on a server and prints the output.
 *
 * The server must have an ed25519 host key. Print its fingerprint on the server with:
 * ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub
 */
#include <SPI.h>
#include <Ethernet.h>
#include "TinySSHClient.h"

byte mac[] = {0xDE, 0xAD, 0xBE, 0xEF, 0xFE, 0xED};
IPAddress ip(192, 168, 1, 7);
IPAddress dns(192, 168, 1, 1);
IPAddress gateway(192, 168, 1, 1);
IPAddress subnet(255, 255, 255, 0);
IPAddress ssh_host(192, 168, 1, 10);
const char* ssh_host_key = "SHA256:replace-with-the-fingerprint-of-the-server";

EthernetClient eth;
TinySSHClient client(eth);

void setup() {
  Serial.begin(115200);
  // setup logger
  TinySSHLogger.begin(Serial, TinySSHLogLevel::Info);
  Ethernet.begin(mac, ip, dns, gateway, subnet);

  if (!client.setHostKey(ssh_host_key)) {
    Serial.println("The fingerprint is not valid");
  }
  client.setUser("user", "password");
  if (client.connect(ssh_host, 22)) {
    client.execute("uptime", Serial);
    client.stop();
  } else {
    Serial.println(client.errorText());
  }
}

void loop() {}
