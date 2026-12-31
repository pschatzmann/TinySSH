/**
 * @file wifi-sftp-server.ino
 * @brief SFTP server for the files of an SD card.
 *
 * Use any SFTP client, e.g. FileZilla or WinSCP (protocol SFTP, port 22), or
 *   sftp admin@<ip address>
 *   scp data.csv admin@<ip address>:/data.csv
 *
 * Everybody who can log in can read, change and delete the files. Use setReadOnly(true) to
 * prevent changes, or define a directory: TinySFTPServer sftp(SD, "/public");
 *
 * The server creates a new host key at each start, so the client will complain after a
 * restart. The example esp32-ssh-hostkey shows how to store the key.
 */
#include <SPI.h>
#include <SD.h>    // or any other file system, e.g. LittleFS.h
#include <WiFi.h>  // ESP8266: use ESP8266WiFi.h
#include "TinySFTPServer.h"

const char* ssid = "ssid";
const char* password = "pwd";
const int pin_sd_cs = 13;

WiFiServer wifi(22);
TinySSHServer<WiFiServer, WiFiClient> server(wifi);
TinySFTPServer sftp(SD);

void login() {
  WiFi.begin(ssid, password);
  Serial.println("Connecting to WiFi...");
  while (WiFi.status() != WL_CONNECTED) {
    delay(100);
  }
#ifdef ESP32
  WiFi.setSleep(false);  // power save mode makes the answers slower
#endif
  Serial.print("Connect with: sftp admin@");
  Serial.println(WiFi.localIP());
}

void setup() {
  Serial.begin(115200);
  // setup logger
  TinySSHLogger.begin(Serial, TinySSHLogLevel::Info);

  if (!SD.begin(pin_sd_cs)) {
    Serial.println("Card Mount Failed");
  }

  // start the network first: the ESP32 needs it to create random numbers
  login();

  // define who can log in
  server.addUser("admin", "change-me");

  // provide the files
  server.addSubsystem("sftp", sftp);

  // start server
  if (!server.begin()) {
    Serial.println("The server could not be started");
  }
}

void loop() { server.processCommand(); }
