# Platforms and memory

TinySSH works on the platforms that are supported by TinyTLS. The board needs an Arduino
network library with a `Client` class, and for the server a `Server` class with `accept()`,
e.g. the libraries WiFi, ESP8266WiFi and Ethernet (version 2).

## Compiled boards

The library has not been run on hardware yet. These examples were compiled:

| Core | Board | Example |
|------|-------|---------|
| esp32:esp32 4.0.0 | ESP32 | all WiFi examples |
| esp8266:esp8266 3.1.2 | generic ESP8266 | WiFi server |
| rp2040:rp2040 6.4.0 | Pico W | WiFi server and client |
| arduino:mbed_giga 4.6.0 | Giga R1 | WiFi server |
| arduino:renesas_uno 1.6.0 | UNO R4 WiFi | Ethernet server and client |
| STMicroelectronics:stm32 3.1.0 | Nucleo F429ZI | Ethernet server |
| arduino:samd 1.8.14 | MKR Zero | Ethernet server |
| arduino:sam 1.6.12 | Due | Ethernet server |

AVR boards such as the UNO R3 do not have enough memory.

## Memory

| Data | Size | Placement |
|------|------|-----------|
| Connection of a server or client | 9.9 KB | heap, only while connected |
| `TinySSHServer` object | 1.2 KB | where you define it |
| `TinySSHClient` object | 0.7 KB | where you define it |
| Login with a public key (server) | about 3 KB | stack |

The sizes were determined for a 32-bit ARM board with the default settings. If there is not
enough heap, the server refuses the connection. Reduce `TINYSSH_WINDOW_SIZE` and
`TINYSSH_MAX_DATA_SIZE` to save memory. `TINYSSH_MAX_PACKET_SIZE` must be large enough for the
first message of the peer, which is about 2000 bytes with recent versions of OpenSSH.

The ESP8266 has a stack of only 4 KB: do not call `processCommand()` or `connect()` from
functions that use much stack themselves.

## Random numbers

SSH is not secure without good random numbers. The library uses the hardware generator of the
board. If there is none (e.g. SAMD21, Due, and STM32 without RNG), `begin()` and `connect()`
return false until you add a source:

```cpp
#include <TinyTLS.h>
tinytls::JitterEntropySource jitter;
server.addEntropySource(jitter);
```

Read the
[description in TinyTLS](https://github.com/pschatzmann/TinyTLS/blob/main/docs/platforms.md#entropy)
first: the jitter source is not suitable for every board and must be checked. A secure element
is the better choice.

On an ESP32 start WiFi before you call `begin()`, `createHostKey()`, `createPrivateKey()` or
`connect()`: its generator needs the radio. With Ethernet, the radio has to be started for this
purpose, e.g. with `WiFi.mode(WIFI_STA)`.
