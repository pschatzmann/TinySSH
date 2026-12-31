/**
 * @file buffer.h
 * Reading and writing of the SSH data types (RFC 4251 section 5), and a ring buffer.
 */
#pragma once

#include <stddef.h>
#include <stdint.h>
#include <string.h>

namespace tinyssh {

/** Reads a 32-bit big-endian number. */
inline uint32_t readU32(const uint8_t *p) {
  return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

/** Writes a 32-bit big-endian number. */
inline void writeU32(uint8_t *p, uint32_t v) {
  p[0] = (uint8_t)(v >> 24);
  p[1] = (uint8_t)(v >> 16);
  p[2] = (uint8_t)(v >> 8);
  p[3] = (uint8_t)v;
}

/** @brief Bytes in a received packet. They are not terminated and only valid while the packet is processed. */
struct Bytes {
  const uint8_t *data;  ///< First byte.
  size_t len;           ///< Number of bytes.

  /** Compares with a text. */
  bool equals(const char *text) const {
    return strlen(text) == len && memcmp(text, data, len) == 0;
  }

  /** Interprets the bytes as a name-list and returns true if it contains the name. */
  bool listContains(const char *name) const {
    size_t n = strlen(name);
    size_t start = 0;
    for (size_t i = 0; i <= len; i++) {
      if (i < len && data[i] != ',') continue;
      if (i - start == n && memcmp(data + start, name, n) == 0) return true;
      start = i + 1;
    }
    return false;
  }

  /** Interprets the bytes as a name-list and returns true if it begins with the name. */
  bool listStartsWith(const char *name) const {
    size_t n = strlen(name);
    return len >= n && memcmp(data, name, n) == 0 && (len == n || data[n] == ',');
  }

  /**
   * Copies the bytes to a terminated string. Returns false if they do not fit into
   * size, or if they contain a zero byte.
   */
  bool copyTo(char *out, size_t size) const {
    if (len >= size || (len > 0 && memchr(data, 0, len) != nullptr)) return false;
    if (len > 0) memcpy(out, data, len);
    out[len] = 0;
    return true;
  }
};

/**
 * @brief Bounds-checked reader. After an error all values are zero or empty, and ok() is false.
 */
class PacketReader {
 public:
  /** Reads from len bytes at data. */
  PacketReader(const uint8_t *data, size_t len) : data_(data), len_(len), pos_(0), ok_(true) {}

  /** Reads a byte. */
  uint8_t u8() { return need(1) ? data_[pos_++] : 0; }
  /** Reads a boolean. */
  bool boolean() { return u8() != 0; }
  /** Reads a 32-bit number. */
  uint32_t u32() {
    if (!need(4)) return 0;
    pos_ += 4;
    return readU32(data_ + pos_ - 4);
  }
  /** Reads n bytes without a length field. */
  Bytes raw(size_t n) {
    Bytes result = {data_, 0};
    if (!need(n)) return result;
    result.data = data_ + pos_;
    result.len = n;
    pos_ += n;
    return result;
  }
  /** Reads a string: a length followed by the bytes. */
  Bytes string() { return raw(u32()); }

  /** False if the data ended too early. */
  bool ok() const { return ok_; }
  /** Current position. */
  size_t position() const { return pos_; }
  /** Number of unread bytes. */
  size_t remaining() const { return len_ - pos_; }
  /** The complete data. */
  const uint8_t *data() const { return data_; }

 private:
  bool need(size_t n) {
    if (ok_ && n <= len_ - pos_) return true;
    ok_ = false;
    pos_ = len_;
    return false;
  }

  const uint8_t *data_;
  size_t len_;
  size_t pos_;
  bool ok_;
};

/** @brief Bounds-checked writer. ok() is false if the data did not fit. */
class PacketWriter {
 public:
  /** Writes to a buffer with the given size. */
  PacketWriter(uint8_t *data, size_t size) : data_(data), size_(size), len_(0), ok_(true) {}

  /** Writes a byte. */
  PacketWriter &u8(uint8_t v) { return raw(&v, 1); }
  /** Writes a boolean. */
  PacketWriter &boolean(bool v) { return u8(v ? 1 : 0); }
  /** Writes a 32-bit number. */
  PacketWriter &u32(uint32_t v) {
    uint8_t b[4];
    writeU32(b, v);
    return raw(b, 4);
  }
  /** Writes bytes without a length field. */
  PacketWriter &raw(const uint8_t *p, size_t n) {
    if (!ok_ || n > size_ - len_) {
      ok_ = false;
      return *this;
    }
    if (n > 0) memcpy(data_ + len_, p, n);
    len_ += n;
    return *this;
  }
  /** Writes a string: a length followed by the bytes. */
  PacketWriter &string(const uint8_t *p, size_t n) { return u32((uint32_t)n).raw(p, n); }
  /** Writes a text as string. */
  PacketWriter &string(const char *text) { return string((const uint8_t *)text, strlen(text)); }

  /** False if the buffer was too small. */
  bool ok() const { return ok_; }
  /** Number of bytes written. */
  size_t length() const { return len_; }
  /** The buffer. */
  uint8_t *data() { return data_; }

 private:
  uint8_t *data_;
  size_t size_;
  size_t len_;
  bool ok_;
};

/** @brief Ring buffer with a fixed size. */
template <size_t N>
class RingBuffer {
 public:
  /** Number of stored bytes. */
  size_t available() const { return count_; }
  /** Number of bytes that can be added. */
  size_t space() const { return N - count_; }
  /** Removes all bytes. */
  void clear() { head_ = count_ = 0; }
  /** Adds bytes. The caller checks space(). */
  void push(const uint8_t *p, size_t n) {
    for (size_t i = 0; i < n && count_ < N; i++) {
      data_[(head_ + count_) % N] = p[i];
      count_++;
    }
  }
  /** Returns the next byte without removing it, or -1. */
  int peek() const { return count_ == 0 ? -1 : data_[head_]; }
  /** Removes and returns the next byte, or -1. */
  int pop() {
    if (count_ == 0) return -1;
    uint8_t b = data_[head_];
    head_ = (head_ + 1) % N;
    count_--;
    return b;
  }

 private:
  uint8_t data_[N];
  size_t head_ = 0;
  size_t count_ = 0;
};

}  // namespace tinyssh
