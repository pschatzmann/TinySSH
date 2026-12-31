# TinySSH

[![Arduino Library](https://img.shields.io/badge/Arduino-Library-blue.svg)](https://www.arduino.cc/reference/en/libraries/)
[![CMake](https://img.shields.io/badge/CMake-Supported-blue.svg)](CMakeLists.txt)
[![License: Apache](https://img.shields.io/badge/License-Apache-yellow.svg)](https://opensource.org/licenses/Apache-2.0)

TinySSH is a header-only SSH server and client for Arduino:

- **Server**: use your own commands from any SSH client. The API corresponds to the
  [TinyTelnetServer](https://github.com/pschatzmann/TinyTelnetServer).
- **Client**: execute commands on a computer or another board and read the output.
- **Files**: the SFTP server provides the files of your board, and the SFTP client uploads, downloads
  and manages files on a computer.
- **Network**: WiFi, Ethernet and every other library with an Arduino `Client`.
- **Cryptography**: provided by [TinyTLS](https://github.com/pschatzmann/TinyTLS).

## Why another SSH library?

There are already good SSH libraries for microcontrollers:

- [LibSSH-ESP32](https://github.com/ewpa/LibSSH-ESP32) is a port of the well-known libssh. It
  supports many more algorithms and also SCP, but it only runs on the ESP32 and has a C API.
- [wolfSSH](https://github.com/wolfSSL/wolfssh) is a C library for embedded systems. It needs
  wolfSSL and is licensed under the GPLv3 or a commercial license.

TinySSH has a different goal: a small library that feels like Arduino.

- **Not only for the ESP32**: it works with any Arduino `Client`, so with WiFi and Ethernet, and
  compiles for ESP32, ESP8266, RP2040, STM32, SAMD and [other boards](https://github.com/pschatzmann/TinySSH/wiki/Platforms).
- **A few lines are enough**: the server calls your functions, and the client is an Arduino
  `Client`. No knowledge of the SSH protocol is needed.
- **No additional tasks**: everything is done in `loop()`.
- **Testable**: the same code runs on the desktop, where it is tested with OpenSSH.

The price is a small scope: there is one modern algorithm for each purpose, and no RSA keys, SCP
or port forwarding. TinySSH is also new and has not been audited, see
[Security](https://github.com/pschatzmann/TinySSH/wiki/Security). Use one of the libraries above if you need more.

## Server

```cpp
#include <WiFi.h>
#include "TinySSHServer.h"

WiFiServer wifi(22);
TinySSHServer<WiFiServer, WiFiClient> server(wifi);

bool ping(tinyssh::Str& cmd, tinyssh::Vector<tinyssh::Str> parameters, Print& out,
          tinyssh::CommandServer* self) {
  out.println("pong");
  return true;
}

void setup() {
  WiFi.begin("ssid", "password");
  while (WiFi.status() != WL_CONNECTED) delay(100);

  server.addUser("admin", "change-me");
  server.addCommand("ping", ping, ": replies with pong");
  server.begin();
}

void loop() { server.processCommand(); }
```

Connect with `ssh admin@<ip address>`, or execute a single command with
`ssh admin@<ip address> ping`.

## Client

```cpp
#include <WiFi.h>
#include "TinySSHClient.h"

WiFiClient wifi;
TinySSHClient client(wifi);

void readUptime() {
  client.setHostKey("SHA256:...");  // fingerprint of the server
  if (client.connect("192.168.1.10", 22, "user", "password")) {
    client.execute("uptime", Serial);
    client.stop();
  }
}
```

## SFTP Server

`TinySFTPServer` provides the files of an SD card, LittleFS or any other Arduino file system to
SFTP clients like FileZilla, WinSCP, `sftp` and `scp`:

```cpp
#include <SD.h>  // before TinySFTPServer.h
#include "TinySFTPServer.h"

TinySFTPServer sftp(SD);  // or a directory: sftp(SD, "/public")

void setup() {
  // ... start the SD card and the network, and add a user like above
  server.addSubsystem("sftp", sftp);
  server.begin();
}
```

It works together with your own commands. Every user who can log in has access to all files below
the directory; `sftp.setReadOnly(true)` prevents changes. Things to know:

- A connection can open 4 files at the same time (`TINYSFTP_MAX_FILES`).
- An existing file is not replaced by a rename. The classic `SD` library cannot rename at all, and
  it does not provide the time of a file.
- Permissions and times that a client wants to set are ignored.
- `scp` must use the SFTP protocol. This is the default since OpenSSH 9.0; use `scp -s` with 8.7 to 8.9.

See the example [wifi-sftp-server](examples/wifi-sftp-server/wifi-sftp-server.ino).

## SFTP Client

`TinySFTPClient` gives access to the files of an SSH server. It uses the connection of a
`TinySSHClient`:

```cpp
#include "TinySFTPClient.h"

TinySFTPClient sftp(client);

void files() {  // after client.connect()
  if (!sftp.begin()) return;
  sftp.get("report.txt", Serial);              // download to any Print
  sftp.put(sd_file, "data/values.csv");        // upload from any Stream

  SFTPFile log = sftp.open("log.txt", SFTPMode::Append);  // use it like an Arduino File
  log.println("hello");
  if (!log.close()) Serial.println(sftp.statusText());

  sftp.list("data", [](const SFTPInfo& info) { Serial.println(info.name); });
  sftp.end();
}
```

There are also `info()`, `exists()`, `remove()`, `rename()`, `mkdir()` and `rmdir()`. A command
that is executed with the `TinySSHClient` ends SFTP; call `begin()` to use it again. See the
example [wifi-sftp-client](examples/wifi-sftp-client/wifi-sftp-client.ino).

## Documentation

- [Usage](https://github.com/pschatzmann/TinySSH/wiki/Usage): server, client, keys, errors and settings
- [Security](https://github.com/pschatzmann/TinySSH/wiki/Security): algorithms, host keys and known limits
- [Platforms and memory](https://github.com/pschatzmann/TinySSH/wiki/Platforms): boards, random numbers, memory use
- [Testing](https://github.com/pschatzmann/TinySSH/wiki/Testing): desktop build with CMake and the tests
- [API reference (class documentation)](https://pschatzmann.github.io/TinySSH/annotated.html): generated by Doxygen on every push to `main`
  (locally: `mkdir -p build && doxygen Doxyfile`, output in `docs/html`)

## Installation

You can download the library as zip and call include Library -> zip library. Or you can git clone this project and [TinyTLS](https://github.com/pschatzmann/TinyTLS), which provides the cryptography, into the Arduino libraries folder e.g. with

```
cd  ~/Documents/Arduino/libraries
git clone https://github.com/pschatzmann/TinyTLS.git
git clone https://github.com/pschatzmann/TinySSH.git
```

I recommend to use git because you can easily update to the latest version just by executing the `git pull` command in the project folders.

For CMake-based projects (desktop), `CMakeLists.txt` provides a `TinySSH` INTERFACE target - see [Testing](https://github.com/pschatzmann/TinySSH/wiki/Testing).

## Sponsor This Project

If you find this library helpful, consider supporting its development:

- [Buy me a coffee](https://www.buymeacoffee.com/philschatzh)
- [PayPal](https://paypal.me/pschatzmann?country.x=CH&locale.x=en_US)

## License

[Apache License 2.0](LICENSE)
