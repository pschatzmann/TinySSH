// TinySSHClient and TinySSHServer which are connected in memory.
#pragma once

#include <Arduino.h>
#include <atomic>
#include <thread>
#include "TinySSH.h"
#include "memory_net.h"

class StringPrint : public Print {
 public:
  size_t write(uint8_t c) override {
    text += (char)c;
    return 1;
  }
  std::string text;
};

struct Fixture {
  Fixture() : server(net_server), client(net_client) {
    server.addUser("admin", "secret");
    net_client.on_connect = [this](MemoryClient &c) {
      link = std::make_shared<MemoryLink>();
      link->max_write = max_write;
      link->filter = filter;
      net_server.add(link);
      c.setLink(link, 0);
      return 1;
    };
    net_client.idle = [this]() { server.processCommand(); };
    client.setInsecure();
  }
  ~Fixture() {
    stopping = true;
    if (thread.joinable()) thread.join();
  }
  /// Runs the server in parallel: needed if a command waits for the client
  void startThread() {
    net_client.idle = nullptr;
    thread = std::thread([this]() {
      while (!stopping) {
        server.processCommand();
        std::this_thread::yield();
      }
    });
  }
  bool connect(const char *user = "admin", const char *password = "secret") {
    return client.connect("memory", 22, user, password);
  }
  std::string run(const char *command) {
    StringPrint out;
    status = client.execute(command, out);
    return out.text;
  }
  /// Reads until the text was received
  bool expect(const std::string &text) {
    uint32_t start = millis();
    received.clear();
    while (millis() - start < 2000) {
      int c = client.read();
      if (c >= 0) received += (char)c;
      if (received.find(text) != std::string::npos) return true;
    }
    fprintf(stderr, "  received: %s\n", received.c_str());
    return false;
  }

  MemoryServer net_server;
  MemoryClient net_client;
  std::shared_ptr<MemoryLink> link;
  size_t max_write = 0;
  std::function<void(int, std::string &)> filter;
  TinySSHServer<MemoryServer, MemoryClient> server;
  TinySSHClient client;
  int status = 0;
  std::string received;
  std::atomic<bool> stopping{false};
  std::thread thread;
};
