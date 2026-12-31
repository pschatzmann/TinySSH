/**
 * @file keys.h
 * Ed25519 keys in the text and binary formats of OpenSSH.
 */
#pragma once

#include <TinyTLS.h>
#include "buffer.h"

namespace tinyssh {

/** @brief Base64 (RFC 4648) without line breaks. */
class Base64Codec {
 public:
  /** Encodes data to a terminated string. out needs 4 * ((len + 2) / 3) + 1 bytes. */
  static size_t encode(const uint8_t *in, size_t len, char *out, bool padding = true) {
    static const char digits[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t n = 0;
    for (size_t i = 0; i < len; i += 3) {
      size_t have = len - i < 3 ? len - i : 3;
      uint32_t v = (uint32_t)in[i] << 16;
      if (have > 1) v |= (uint32_t)in[i + 1] << 8;
      if (have > 2) v |= in[i + 2];
      for (size_t j = 0; j < 4; j++) {
        if (j <= have) {
          out[n++] = digits[(v >> (18 - 6 * j)) & 63];
        } else if (padding) {
          out[n++] = '=';
        }
      }
    }
    out[n] = 0;
    return n;
  }

  /**
   * Decodes up to the first character that is neither a digit nor white space, or to the
   * first blank if stop_at_blank is true. Returns false if out is too small.
   */
  static bool decode(const char *in, uint8_t *out, size_t size, size_t &len, bool stop_at_blank) {
    uint32_t bits = 0;
    int count = 0;
    len = 0;
    for (; *in != 0; in++) {
      if (*in == ' ' || *in == '\r' || *in == '\n' || *in == '\t') {
        if (stop_at_blank) break;
        continue;
      }
      int v = value(*in);
      if (v < 0) break;
      bits = (bits << 6) | (uint32_t)v;
      count += 6;
      if (count >= 8) {
        count -= 8;
        if (len >= size) return false;
        out[len++] = (uint8_t)(bits >> count);
      }
    }
    return true;
  }

 private:
  static int value(char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
  }
};

/** Name of the only supported key type. */
#define TINYSSH_KEY_TYPE "ssh-ed25519"

/** @brief Conversions of Ed25519 keys. */
class KeyFormat {
 public:
  static constexpr size_t BlobSize = 51;         ///< Size of a binary public key.
  static constexpr size_t FingerprintSize = 51;  ///< Size of a fingerprint text with terminator.
  static constexpr size_t PublicTextSize = 81;   ///< Size of a public key text with terminator.

  /** Converts a public key to the binary format. */
  static void toBlob(const uint8_t pub[32], uint8_t blob[BlobSize]) {
    PacketWriter w(blob, BlobSize);
    w.string(TINYSSH_KEY_TYPE).string(pub, 32);
  }

  /** Reads a public key in the binary format. */
  static bool fromBlob(Bytes blob, uint8_t pub[32]) {
    PacketReader r(blob.data, blob.len);
    Bytes type = r.string();
    Bytes key = r.string();
    if (!r.ok() || r.remaining() != 0 || !type.equals(TINYSSH_KEY_TYPE) || key.len != 32) return false;
    memcpy(pub, key.data, 32);
    return true;
  }

  /** Reads a public key as text: "ssh-ed25519 AAAA... comment". */
  static bool fromText(const char *text, uint8_t pub[32]) {
    const size_t n = strlen(TINYSSH_KEY_TYPE);
    if (text == nullptr || strncmp(text, TINYSSH_KEY_TYPE " ", n + 1) != 0) return false;
    text += n;
    while (*text == ' ') text++;
    uint8_t blob[BlobSize];
    Bytes b = {blob, 0};
    return Base64Codec::decode(text, blob, sizeof(blob), b.len, true) && fromBlob(b, pub);
  }

  /** Writes a public key as text: "ssh-ed25519 AAAA...". */
  static void toText(const uint8_t pub[32], char out[PublicTextSize]) {
    uint8_t blob[BlobSize];
    toBlob(pub, blob);
    const size_t n = strlen(TINYSSH_KEY_TYPE " ");
    memcpy(out, TINYSSH_KEY_TYPE " ", n);
    Base64Codec::encode(blob, sizeof(blob), out + n);
  }

  /** SHA-256 hash of the binary public key. */
  static void hash(const uint8_t pub[32], uint8_t out[32]) {
    uint8_t blob[BlobSize];
    toBlob(pub, blob);
    tinytls::Sha256 sha;
    sha.update(blob, sizeof(blob));
    sha.finish(out);
  }

  /** Writes the fingerprint in the format of OpenSSH: "SHA256:...". */
  static void fingerprint(const uint8_t pub[32], char out[FingerprintSize]) {
    uint8_t digest[32];
    hash(pub, digest);
    memcpy(out, "SHA256:", 7);
    Base64Codec::encode(digest, sizeof(digest), out + 7, false);
  }

  /**
   * Reads the seed from an Ed25519 private key file of OpenSSH without passphrase
   * ("-----BEGIN OPENSSH PRIVATE KEY-----"). The comment can have up to about 200 characters.
   */
  static bool fromPrivateText(const char *text, uint8_t seed[32]) {
    static const char begin[] = "-----BEGIN OPENSSH PRIVATE KEY-----";
    static const char magic[] = "openssh-key-v1";  // the terminator is part of it
    const char *start = text == nullptr ? nullptr : strstr(text, begin);
    if (start == nullptr) return false;
    uint8_t data[512];
    size_t len = 0;
    bool ok = Base64Codec::decode(start + sizeof(begin) - 1, data, sizeof(data), len, false);
    PacketReader r(data, len);
    Bytes m = r.raw(sizeof(magic));
    ok = ok && r.ok() && memcmp(m.data, magic, sizeof(magic)) == 0;
    ok = ok && r.string().equals("none");  // cipher
    ok = ok && r.string().equals("none");  // key derivation
    r.string();                            // its options
    ok = ok && r.u32() == 1;               // number of keys
    r.string();                            // public key
    Bytes secret = r.string();
    ok = ok && r.ok();
    if (ok) {
      PacketReader s(secret.data, secret.len);
      uint32_t check = s.u32();
      ok = s.u32() == check && s.string().equals(TINYSSH_KEY_TYPE);
      s.string();  // public key
      Bytes key = s.string();
      ok = ok && s.ok() && key.len == 64;
      if (ok) memcpy(seed, key.data, 32);
    }
    tinytls::secureWipe(data, sizeof(data));
    return ok;
  }
};

}  // namespace tinyssh
