/**
 * @file wifi-ssh-server.ino
 * @brief SSH server with WiFi. It provides a command to control an LED.
 *
 * Connect with: ssh admin@<ip address>
 * or execute a single command: ssh admin@<ip address> led on
 *
 * The server creates a new host key at each start, so the SSH client will complain after a
 * restart. The example esp32-ssh-hostkey shows how to store the key.
 */
#include <WiFi.h>  // ESP8266: use ESP8266WiFi.h
#include "TinySSHServer.h"

#ifndef LED_BUILTIN
#define LED_BUILTIN 22
#endif

const char* ssid = "ssid";
const char* password = "pwd";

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

// Callback function for the ping command
bool ping(tinyssh::Str& cmd, tinyssh::Vector<tinyssh::Str> parameters, Print& out,
          tinyssh::CommandServer* self) {
  out.println("pong");
  return true;
}

// Callback function for the led command
bool led(tinyssh::Str& cmd, tinyssh::Vector<tinyssh::Str> parameters, Print& out,
         tinyssh::CommandServer* self) {
  if (parameters.size() != 1 || (!parameters[0].equals("on") && !parameters[0].equals("off"))) {
    out.println("led Error: the parameter must be on or off");
    return false;
  }
  digitalWrite(LED_BUILTIN, parameters[0].equals("on") ? HIGH : LOW);
  out.println("OK");
  return true;
}

void setup() {
  Serial.begin(115200);
  pinMode(LED_BUILTIN, OUTPUT);
  // setup logger
  TinySSHLogger.begin(Serial, TinySSHLogLevel::Info);

  // start the network first: the ESP32 needs it to create random numbers
  login();

  // define who can log in
  server.addUser("admin", "change-me");
  // server.addAuthorizedKey("admin", "ssh-ed25519 AAAA...");  // content of ~/.ssh/id_ed25519.pub

  // register any commands
  server.addCommand("led", led, " (on|off): Turns the LED on or off");
  server.addCommand("ping", ping, ": (no parameters) - just replies with pong");

  // start server
  if (!server.begin()) {
    Serial.println("The server could not be started");
  }
}

void loop() { server.processCommand(); }
