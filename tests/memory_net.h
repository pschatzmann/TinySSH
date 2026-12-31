// Network client and server in memory. Client and server run in the same thread: when one
// side waits for data, the idle function lets the other side work. The access is locked, so
// the server can also run in a thread of its own.
#pragma once

#include <Arduino.h>
#include <Client.h>
#include <deque>
#include <functional>
#include <memory>
#include <mutex>
#include <string>

struct MemoryLink {
  std::recursive_mutex mutex;
  std::deque<uint8_t> data[2];  // received by side 0 and by side 1
  bool open = true;
  bool stopped[2] = {false, false};  // the side has called stop()
  size_t max_write = 0;  // limits the size of a write if not 0
  // called with the data written by a side, which can be modified
  std::function<void(int side, std::string &data)> filter;
};

class MemoryClient : public Client {
 public:
  MemoryClient() {}
  MemoryClient(std::shared_ptr<MemoryLink> link, int side) : link_(link), side_(side) {}

  int connect(IPAddress, uint16_t) override { return on_connect ? on_connect(*this) : 0; }
  int connect(const char *, uint16_t) override { return on_connect ? on_connect(*this) : 0; }
  size_t write(uint8_t c) override { return write(&c, 1); }
  size_t write(const uint8_t *buf, size_t size) override {
    if (!link_) return 0;
    std::lock_guard<std::recursive_mutex> lock(link_->mutex);
    if (!link_->open) {
      reset_ = true;  // a real connection reports an error now
      return 0;
    }
    if (link_->max_write > 0 && size > link_->max_write) size = link_->max_write;
    std::string s((const char *)buf, size);
    if (link_->filter) link_->filter(side_, s);
    for (char c : s) link_->data[1 - side_].push_back((uint8_t)c);
    return size;
  }
  int available() override {
    if (!link_) return 0;
    int n = count();
    if (n == 0 && idle) {
      idle();
      n = count();
    }
    return n;
  }
  int read() override {
    uint8_t c;
    return read(&c, 1) == 1 ? c : -1;
  }
  int read(uint8_t *buf, size_t size) override {
    if (!link_) return -1;
    std::lock_guard<std::recursive_mutex> lock(link_->mutex);
    if (link_->data[side_].empty()) return -1;
    size_t n = 0;
    auto &in = link_->data[side_];
    while (n < size && !in.empty()) {
      buf[n++] = in.front();
      in.pop_front();
    }
    return (int)n;
  }
  int peek() override {
    if (!link_) return -1;
    std::lock_guard<std::recursive_mutex> lock(link_->mutex);
    return link_->data[side_].empty() ? -1 : link_->data[side_].front();
  }
  void flush() override {}
  void stop() override {
    if (!link_) return;
    std::lock_guard<std::recursive_mutex> lock(link_->mutex);
    link_->open = false;
    link_->stopped[side_] = true;
  }
  uint8_t connected() override {
    if (!link_) return false;
    std::lock_guard<std::recursive_mutex> lock(link_->mutex);
    return link_->open || (!reset_ && !link_->data[side_].empty());
  }
  operator bool() override { return link_ != nullptr; }  // like the EthernetClient

  void setLink(std::shared_ptr<MemoryLink> link, int side) {
    reset_ = false;
    link_ = link;
    side_ = side;
  }

  std::function<void()> idle;
  std::function<int(MemoryClient &)> on_connect;

 private:
  int count() {
    std::lock_guard<std::recursive_mutex> lock(link_->mutex);
    return (int)link_->data[side_].size();
  }

  std::shared_ptr<MemoryLink> link_;
  int side_ = 0;
  bool reset_ = false;
};

class MemoryServer {
 public:
  void begin() {}
  void add(std::shared_ptr<MemoryLink> link) {
    std::lock_guard<std::mutex> lock(mutex);
    pending.push_back(link);
  }
  MemoryClient accept() {
    std::lock_guard<std::mutex> lock(mutex);
    if (pending.empty()) return MemoryClient();
    auto link = pending.front();
    pending.pop_front();
    return MemoryClient(link, 1);
  }

 private:
  std::mutex mutex;
  std::deque<std::shared_ptr<MemoryLink>> pending;
};
