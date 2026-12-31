/**
 * @file ethernet-ssh-server.ino
 * @brief SSH server with Ethernet. It provides a command to control an LED.
 *
 * Connect with: ssh admin@192.168.1.7
 */
#include <SPI.h>
#include <Ethernet.h>
#include "TinySSHServer.h"

#ifndef LED_BUILTIN
#define LED_BUILTIN 22
#endif

byte mac[] = {0xDE, 0xAD, 0xBE, 0xEF, 0xFE, 0xED};
IPAddress ip(192, 168, 1, 7);
IPAddress dns(192, 168, 1, 1);
IPAddress gateway(192, 168, 1, 1);
IPAddress subnet(255, 255, 255, 0);

EthernetServer eth(22);
TinySSHServer<EthernetServer, EthernetClient> server(eth);

// Boards without a hardware random generator (e.g. SAMD21, Due) need another random source.
// Read "Random numbers" before you use this one:
// https://github.com/pschatzmann/TinySSH/wiki/Platforms#random-numbers
// tinytls::JitterEntropySource jitter;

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

  // start the Ethernet connection
  Ethernet.begin(mac, ip, dns, gateway, subnet);
  Serial.print("Connect with: ssh admin@");
  Serial.println(Ethernet.localIP());

  // server.addEntropySource(jitter);

  // define who can log in
  server.addUser("admin", "change-me");

  // register the led command
  server.addCommand("led", led, " (on|off): Turns the LED on or off");

  // start server
  if (!server.begin()) {
    Serial.println("The server could not be started");
  }
}

void loop() { server.processCommand(); }
