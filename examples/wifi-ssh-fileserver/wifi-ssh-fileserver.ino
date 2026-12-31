/**
 * @file wifi-ssh-fileserver.ino
 * @brief File commands (ls, cat, write, cp, mv, rm...) for the SD card of an ESP32 over SSH.
 *
 * Open a shell:    ssh admin@<ip address>
 * Download a file: ssh admin@<ip address> cat /data.csv > data.csv
 * Upload a file:   ssh admin@<ip address> write /data.csv < data.csv
 *
 * Everybody who can log in can read, change and delete all files of the card.
 */
#include <SPI.h>
#include <SD.h>
#include <WiFi.h>
#include "TinySSHServer.h"
#include "SDFileCommands.h"

const char* ssid = "ssid";
const char* password = "pwd";
const int pin_sd_cs = 13;

WiFiServer wifi(22);
TinySSHServer<WiFiServer, WiFiClient> server(wifi);

void login() {
  WiFi.begin(ssid, password);
  Serial.println("Connecting to WiFi...");
  while (WiFi.status() != WL_CONNECTED) {
    delay(100);
  }
  Serial.print("Connect with: ssh admin@");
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

  // register the file commands
  SDFileCommands::addCommands(server);

  // start server
  if (!server.begin()) {
    Serial.println("The server could not be started");
  }
}

void loop() { server.processCommand(); }
