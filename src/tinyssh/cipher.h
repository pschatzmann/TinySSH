/**
 * @file cipher.h
 * Packet encryption chacha20-poly1305@openssh.com.
 */
#pragma once

#include <TinyTLS.h>
#include "buffer.h"

namespace tinyssh {

/** Compares two buffers in constant time. */
inline bool equalConstantTime(const uint8_t *a, const uint8_t *b, size_t len) {
  uint8_t diff = 0;
  for (size_t i = 0; i < len; i++) diff |= (uint8_t)(a[i] ^ b[i]);
  return diff == 0;
}

/**
 * @brief chacha20-poly1305@openssh.com for one direction of a connection.
 *
 * A packet consists of the 4-byte length, the content and a 16-byte tag. The length is
 * encrypted with a key of its own, and the tag covers the encrypted packet.
 */
class PacketCipher {
 public:
  static constexpr size_t KeySize = 64;  ///< Size of the key in bytes.
  static constexpr size_t TagSize = 16;  ///< Size of the tag in bytes.

  /** Defines the key. */
  void setKey(const uint8_t key[KeySize]) {
    payload_.setKey(key);
    length_.setKey(key + 32);
    active_ = true;
  }

  /** True after setKey(). */
  bool active() const { return active_; }

  /** Decrypts the packet length. It is not authenticated yet. */
  uint32_t length(uint32_t seq, const uint8_t in[4]) {
    uint8_t nonce[12], out[4];
    makeNonce(seq, nonce);
    length_.start(nonce, 0);
    length_.update(4, in, out);
    return readU32(out);
  }

  /** Encrypts 4 + len bytes in place and appends the tag. */
  void seal(uint32_t seq, uint8_t *packet, size_t len) {
    uint8_t nonce[12];
    makeNonce(seq, nonce);
    length_.start(nonce, 0);
    length_.update(4, packet, packet);
    payload_.start(nonce, 1);
    payload_.update(len, packet + 4, packet + 4);
    tag(nonce, packet, 4 + len, packet + 4 + len);
  }

  /** Checks the tag and decrypts the len bytes after the length. Returns false if the tag is wrong. */
  bool open(uint32_t seq, uint8_t *packet, size_t len) {
    uint8_t nonce[12], expected[TagSize];
    makeNonce(seq, nonce);
    tag(nonce, packet, 4 + len, expected);
    if (!equalConstantTime(expected, packet + 4 + len, TagSize)) return false;
    payload_.start(nonce, 1);
    payload_.update(len, packet + 4, packet + 4);
    return true;
  }

 private:
  /** The nonce is the sequence number as 64-bit big-endian number; the upper half of the counter is 0. */
  void makeNonce(uint32_t seq, uint8_t nonce[12]) const {
    memset(nonce, 0, 12);
    writeU32(nonce + 8, seq);
  }

  void tag(const uint8_t nonce[12], const uint8_t *data, size_t len, uint8_t out[TagSize]) {
    uint8_t key[32] = {0};
    payload_.start(nonce, 0);
    payload_.update(sizeof(key), key, key);
    tinytls::Poly1305 poly;
    poly.mac(key, data, len, out);
    tinytls::secureWipe(key, sizeof(key));
  }

  tinytls::ChaCha20 payload_;  ///< K_2: content and tag key.
  tinytls::ChaCha20 length_;   ///< K_1: packet length.
  bool active_ = false;
};

}  // namespace tinyssh
