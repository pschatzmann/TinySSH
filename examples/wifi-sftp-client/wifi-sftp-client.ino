/**
 * @file wifi-sftp-client.ino
 * @brief SFTP client with WiFi: writes, reads and lists files on a computer.
 *
 * The server must have an ed25519 host key. Print its fingerprint on the server with:
 * ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub
 */
#include <WiFi.h>  // ESP8266: use ESP8266WiFi.h
#include "TinySFTPClient.h"

const char* ssid = "ssid";
const char* password = "pwd";

const char* ssh_host = "192.168.1.10";
const char* ssh_user = "user";
const char* ssh_password = "password";
const char* ssh_host_key = "SHA256:replace-with-the-fingerprint-of-the-server";

WiFiClient wifi;
TinySSHClient ssh(wifi);
TinySFTPClient sftp(ssh);

void login() {
  WiFi.begin(ssid, password);
  Serial.println("Connecting to WiFi...");
  while (WiFi.status() != WL_CONNECTED) {
    delay(100);
  }
}

// Prints the result of an operation
void result(const char* text, bool ok) {
  Serial.print(text);
  Serial.print(": ");
  Serial.println(ok ? "ok" : sftp.statusText());
}

void setup() {
  Serial.begin(115200);
  // setup logger
  TinySSHLogger.begin(Serial, TinySSHLogLevel::Info);
  login();

  if (!ssh.setHostKey(ssh_host_key)) {
    Serial.println("The fingerprint is not valid");
  }
  if (!ssh.connect(ssh_host, 22, ssh_user, ssh_password)) {
    Serial.print("Connection failed: ");
    Serial.println(ssh.errorText());
    return;
  }
  if (!sftp.begin()) {
    Serial.println("The server does not support SFTP");
    return;
  }

  // Add a line to a file in the home directory of the user
  SFTPFile file = sftp.open("tinyssh-example.txt", SFTPMode::Append);
  file.print("Milliseconds since the start: ");
  file.println(millis());
  result("Write", file.close());

  // Print the content of the file
  result("Read", sftp.get("tinyssh-example.txt", Serial));

  // Files of an SD card can be used in the same way:
  // File local = SD.open("/data.csv");
  // result("Upload", sftp.put(local, "data.csv"));

  // List the home directory
  bool ok = sftp.list(".", [](const SFTPInfo& info) {
    Serial.print(info.is_directory ? "<DIR>" : "     ");
    Serial.print("  ");
    Serial.println(info.name);
  });
  result("List", ok);

  sftp.end();
  ssh.stop();
}

void loop() {}
