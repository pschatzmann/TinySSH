/**
 * @file transport.h
 * SSH transport layer (RFC 4253) for client and server: version exchange, encrypted
 * packets and key exchange.
 */
#pragma once

#include <Arduino.h>
#include <Client.h>
#include <TinyTLS.h>
#include "buffer.h"
#include "cipher.h"
#include "keys.h"
#include "logger.h"
#include "protocol.h"

namespace tinyssh {

/// Side of a connection
enum class Role { Server, Client };

/**
 * @brief SSH transport layer over an Arduino network client.
 *
 * poll() processes the data that has arrived and returns without waiting for more. The
 * subclass gets the messages of the upper layers in onMessage().
 *
 * | Purpose      | Algorithm                       |
 * |--------------|---------------------------------|
 * | Key exchange | curve25519-sha256               |
 * | Host key     | ssh-ed25519                     |
 * | Encryption   | chacha20-poly1305@openssh.com   |
 *
 * The strict key exchange of OpenSSH protects against the Terrapin attack. It is used if
 * the peer supports it.
 */
class SSHTransport {
 public:
  /** Creates one side of a connection. The random generator must be seeded. */
  SSHTransport(Role role, tinytls::Drbg &rng) : role_(role), rng_(rng) {}

  virtual ~SSHTransport() {
    tinytls::secureWipe(rx_, sizeof(rx_));
    tinytls::secureWipe(tx_, sizeof(tx_));
    wipeKeys();
  }

  SSHTransport(const SSHTransport &) = delete;
  SSHTransport &operator=(const SSHTransport &) = delete;

  /** Starts the protocol on an open network connection. The client must outlive this object. */
  bool start(::Client &net) {
    net_ = &net;
    kex_start_ = millis();
    static const char version[] = "SSH-2.0-" TINYSSH_SOFTWARE_NAME "\r\n";
    return writeNet((const uint8_t *)version, sizeof(version) - 1) && sendKexInit();
  }

  /**
   * Processes received data. Call it regularly. It returns after max_packets, or when there is
   * data for the application: with some network libraries available() waits for a while.
   */
  void poll(int max_packets = 8) {
    for (int i = 0; i < max_packets && alive(); i++) {
      if (i > 0 && hasInput()) break;
      if (!(have_version_ ? readPacket() : readVersion())) break;
    }
    if (!alive()) return;
    if (kex_active_ && millis() - kex_start_ > TINYSSH_LOGIN_TIMEOUT_MS) {
      fail(SSHError::Timeout, ReasonKeyExchangeFailed, "key exchange timeout");
    } else if (!kex_active_ && (rx_bytes_ > TINYSSH_REKEY_BYTES || tx_bytes_ > TINYSSH_REKEY_BYTES)) {
      rekey();
    }
  }

  /** Negotiates new keys. */
  bool rekey() {
    if (!encrypted() || kex_active_) return false;
    TINYSSH_LOGD("starting a new key exchange");
    kex_start_ = millis();
    return sendKexInit();
  }

  /** True until the connection ends. */
  bool alive() const { return net_ != nullptr && error_ == SSHError::None; }
  /** True after the first key exchange. */
  bool encrypted() const { return have_session_id_ && rx_cipher_.active() && tx_cipher_.active(); }
  /** True while keys are negotiated. Data cannot be sent then. */
  bool exchangingKeys() const { return kex_active_; }
  /** Number of completed key exchanges. */
  uint32_t keyExchanges() const { return kex_count_; }
  /** The reason why the connection ended. */
  SSHError error() const { return error_; }

  /** Ends the connection and informs the peer. */
  void disconnect(SSHError error = SSHError::Disconnected, DisconnectReason reason = ReasonByApplication,
                  const char *text = "closed") {
    if (!alive()) return;
    closing_ = true;
    begin(MsgDisconnect).u32(reason).string(text).string("");
    send();
    close(error);
    error_ = error;  // keeps the reason if the message could not be sent
  }

 protected:
  static constexpr size_t PayloadOffset = 5;  ///< Packet length and padding length.
  static constexpr size_t MaxPayload = TINYSSH_MAX_DATA_SIZE + 9;  ///< Largest message that can be sent

  /** Processes a message above the transport layer. Returns false if its type is unknown. */
  virtual bool onMessage(uint8_t type, PacketReader &reader) = 0;

  /** True if there is received data for the application. */
  virtual bool hasInput() const { return false; }

  /** Client only: decides if the host key of the server is trusted. */
  virtual bool onHostKey(const uint8_t[32]) { return false; }

  /** Server only: the host key. */
  virtual const tinytls::Ed25519 *hostKey() const { return nullptr; }

  /** Begins a message. Add its content and call send(). */
  PacketWriter &begin(uint8_t type) {
    writer_ = PacketWriter(tx_ + PayloadOffset, MaxPayload);
    return writer_.u8(type);
  }

  /** The message started with begin(), to add more content. */
  PacketWriter &writer() { return writer_; }

  /** Sends the message started with begin(). */
  bool send() {
    if (!alive()) return false;
    if (!writer_.ok()) return fail(SSHError::ProtocolError, ReasonByApplication, "message too long");
    uint8_t type = writer_.data()[0];
    bool transport_message = type < MsgServiceRequest || (type >= MsgKexInit && type < MsgUserauthRequest);
    if (kex_active_ && !transport_message) return defer();
    return sendPayload(writer_.length());
  }

  /** Ends the connection after an error. Always returns false. */
  bool fail(SSHError error, DisconnectReason reason, const char *text) {
    if (alive()) TINYSSH_LOGW("%s: %s", errorString(error), text);
    disconnect(error, reason, text);
    return false;
  }

  /** Reports a malformed or unexpected message. Always returns false. */
  bool protocolError(const char *text) { return fail(SSHError::ProtocolError, ReasonProtocolError, text); }

  /** Identifies the first key exchange. Signatures of a login include it. */
  const uint8_t *sessionId() const { return session_id_; }

  /** Time of the last received packet. */
  uint32_t lastReceived() const { return last_received_; }

  Role role_;  ///< Side of the connection
  tinytls::Drbg &rng_;  ///< Random generator

 private:
  static constexpr size_t MaxVersion = 255;
  static constexpr size_t MaxPadding = 24;
  static constexpr size_t DeferredSize = 256;

  // ------------------------------------------------------------ network

  void close(SSHError error) {
    if (error_ == SSHError::None) error_ = error;
    if (net_ != nullptr) net_->stop();
    net_ = nullptr;
    wipeKeys();
  }

  void wipeKeys() {
    tinytls::secureWipe(ephemeral_, sizeof(ephemeral_));
    tinytls::secureWipe(next_rx_key_, sizeof(next_rx_key_));
    tinytls::secureWipe(next_tx_key_, sizeof(next_tx_key_));
  }

  bool writeNet(const uint8_t *data, size_t len) {
    uint32_t start = millis();
    while (len > 0) {
      size_t n = net_->write(data, len);
      if (n > len) n = 0;  // some cores return an error as (size_t)-1
      data += n;
      len -= n;
      if (n > 0) {
        start = millis();
      } else {
        // The last message is optional, and the peer may have gone already: do not wait
        if (closing_ || !net_->connected() || millis() - start > TINYSSH_WRITE_TIMEOUT_MS) {
          close(SSHError::ConnectionClosed);
          return false;
        }
        delay(1);
      }
    }
    return true;
  }

  /** Reads until n bytes are in the receive buffer. Returns false if some are missing. */
  bool fill(size_t n) {
    while (rx_have_ < n) {
      int avail = net_->available();
      if (avail <= 0) {
        if (!net_->connected()) {
          TINYSSH_LOGI("connection closed by the peer");
          close(SSHError::ConnectionClosed);
        }
        return false;
      }
      size_t want = n - rx_have_;
      if ((size_t)avail < want) want = (size_t)avail;
      int got = net_->read(rx_ + rx_have_, want);
      if (got <= 0 || (size_t)got > want) return false;
      rx_have_ += (size_t)got;
    }
    return true;
  }

  // ------------------------------------------------------------ version

  bool readVersion() {
    while (true) {
      if (rx_have_ > MaxVersion) return protocolError("version line too long");
      if (!fill(rx_have_ + 1)) return false;
      if (rx_[rx_have_ - 1] == '\n') break;
    }
    size_t len = rx_have_ - 1;
    rx_have_ = 0;
    if (len > 0 && rx_[len - 1] == '\r') len--;
    if (len >= 4 && memcmp(rx_, "SSH-", 4) == 0) {
      if (len < 8 || (memcmp(rx_, "SSH-2.0-", 8) != 0 && memcmp(rx_, "SSH-1.99", 8) != 0)) {
        return protocolError("SSH 2 is not supported by the peer");
      }
      memcpy(peer_version_, rx_, len);
      peer_version_len_ = len;
      peer_version_[len] = 0;
      have_version_ = true;
      TINYSSH_LOGD("peer: %s", peer_version_);
      return true;
    }
    // A server can send other lines first
    if (role_ == Role::Server || ++banner_lines_ > 50) return protocolError("no SSH version");
    return true;
  }

  // ------------------------------------------------------------ packets

  bool readPacket() {
    const bool encrypted = rx_cipher_.active();
    if (rx_len_ == 0) {
      if (!fill(4)) return false;
      uint32_t len = encrypted ? rx_cipher_.length(rx_seq_, rx_) : readU32(rx_);
      // The padding fills up a block of 8 bytes, which includes the length only without encryption
      if (len < 8 || (len + (encrypted ? 0 : 4)) % 8 != 0) return protocolError("invalid packet length");
      if (len > TINYSSH_MAX_PACKET_SIZE) {
        return fail(SSHError::PacketTooLarge, ReasonProtocolError, "packet too large");
      }
      rx_len_ = len;
    }
    const size_t len = rx_len_;
    const size_t total = 4 + len + (encrypted ? (size_t)PacketCipher::TagSize : 0);
    if (!fill(total)) return false;
    rx_have_ = 0;
    rx_len_ = 0;
    if (encrypted && !rx_cipher_.open(rx_seq_, rx_, len)) {
      return fail(SSHError::MacError, ReasonMacError, "invalid packet");
    }
    size_t padding = rx_[4];
    if (padding < 4 || padding + 2 > len) return protocolError("invalid padding");
    rx_bytes_ += total;
    last_received_ = millis();
    uint32_t seq = rx_seq_++;
    PacketReader reader(rx_ + PayloadOffset, len - padding - 1);
    process(reader, seq);
    return alive();
  }

  bool sendPayload(size_t len) {
    const bool encrypted = tx_cipher_.active();
    size_t unpadded = 1 + len + (encrypted ? 0 : 4);
    size_t padding = 8 - unpadded % 8;
    if (padding < 4) padding += 8;
    size_t packet_len = 1 + len + padding;
    writeU32(tx_, (uint32_t)packet_len);
    tx_[4] = (uint8_t)padding;
    if (!rng_.random(tx_ + PayloadOffset + len, padding)) {
      close(SSHError::RandomFailed);
      return false;
    }
    size_t total = 4 + packet_len;
    if (encrypted) {
      tx_cipher_.seal(tx_seq_, tx_, packet_len);
      total += PacketCipher::TagSize;
    }
    tx_seq_++;
    tx_bytes_ += total;
    return writeNet(tx_, total);
  }

  /** Keeps a message until the key exchange is complete. */
  bool defer() {
    size_t len = writer_.length();
    if (deferred_len_ + 2 + len > DeferredSize) return protocolError("too many messages during key exchange");
    deferred_[deferred_len_++] = (uint8_t)(len >> 8);
    deferred_[deferred_len_++] = (uint8_t)len;
    memcpy(deferred_ + deferred_len_, writer_.data(), len);
    deferred_len_ += len;
    return true;
  }

  void sendDeferred() {
    size_t pos = 0;
    while (pos < deferred_len_ && alive()) {
      size_t len = ((size_t)deferred_[pos] << 8) | deferred_[pos + 1];
      memcpy(tx_ + PayloadOffset, deferred_ + pos + 2, len);
      pos += 2 + len;
      sendPayload(len);
    }
    deferred_len_ = 0;
  }

  // ------------------------------------------------------------ messages

  void process(PacketReader &r, uint32_t seq) {
    uint8_t type = r.u8();
    TINYSSH_LOGD("received message %d (%d bytes)", (int)type, (int)r.remaining() + 1);
    if (skip_guess_ && type >= MsgKexEcdhInit && type < MsgUserauthRequest) {
      skip_guess_ = false;  // the peer guessed the algorithms wrongly
      return;
    }
    if (type == MsgDisconnect) {
      uint32_t reason = r.u32();
      char text[80];
      if (!r.string().copyTo(text, sizeof(text))) text[0] = 0;
      TINYSSH_LOGI("disconnected by the peer: %s (%u)", text, (unsigned)reason);
      close(SSHError::Disconnected);
      return;
    }
    // Strict key exchange: nothing else is allowed before the first keys are used
    if (strict_ && !encrypted() && type < MsgKexInit) {
      protocolError("unexpected message in the key exchange");
      return;
    }
    if (type == MsgIgnore || type == MsgDebug) return;
    if (type == MsgUnimplemented) {
      TINYSSH_LOGD("message not supported by the peer");
      return;
    }
    if (type >= MsgKexInit && type < MsgUserauthRequest) {
      processKex(type, r, seq);
      return;
    }
    // Between the KEXINIT and the NEWKEYS of the peer only the messages above are allowed
    if (!encrypted() || have_peer_kexinit_) {
      protocolError("unexpected message in the key exchange");
      return;
    }
    if (type == MsgExtInfo) return;
    if (!onMessage(type, r) && alive()) {
      begin(MsgUnimplemented).u32(seq);
      send();
      return;
    }
    if (alive() && !r.ok()) protocolError("message too short");
  }

  void processKex(uint8_t type, PacketReader &r, uint32_t seq) {
    if (type == MsgKexInit && !have_peer_kexinit_) {
      onKexInit(r, seq);
    } else if (type == MsgKexEcdhInit && role_ == Role::Server && expect_ecdh_) {
      onEcdhInit(r);
    } else if (type == MsgKexEcdhReply && role_ == Role::Client && expect_ecdh_) {
      onEcdhReply(r);
    } else if (type == MsgNewKeys && have_next_keys_) {
      onNewKeys();
    } else {
      protocolError("unexpected key exchange message");
    }
  }

  // ------------------------------------------------------------ key exchange

  static const char *kexName() { return "curve25519-sha256"; }
  static const char *kexNameLibssh() { return "curve25519-sha256@libssh.org"; }
  static const char *cipherName() { return "chacha20-poly1305@openssh.com"; }

  /** Builds our KEXINIT. Only the cookie varies, so the message can be built again for the hash. */
  void buildKexInit() {
    PacketWriter &w = begin(MsgKexInit);
    w.raw(cookie_, sizeof(cookie_));
    w.string(role_ == Role::Client
                 ? "curve25519-sha256,curve25519-sha256@libssh.org,kex-strict-c-v00@openssh.com"
                 : "curve25519-sha256,curve25519-sha256@libssh.org,kex-strict-s-v00@openssh.com");
    w.string(TINYSSH_KEY_TYPE);
    w.string(cipherName()).string(cipherName());
    // Not used, because the cipher contains the authentication; some peers want a common name
    w.string("hmac-sha2-256").string("hmac-sha2-256");
    w.string("none").string("none");  // compression
    w.string("").string("");          // languages
    w.boolean(false).u32(0);
  }

  bool sendKexInit() {
    if (!rng_.random(cookie_, sizeof(cookie_))) {
      TINYSSH_LOGE("the random generator is not seeded");
      close(SSHError::RandomFailed);
      return false;
    }
    buildKexInit();
    kex_active_ = true;
    return send();
  }

  void hashString(tinytls::Sha256 &h, const uint8_t *data, size_t len) const {
    uint8_t n[4];
    writeU32(n, (uint32_t)len);
    h.update(n, 4);
    h.update(data, len);
  }

  /** Hashes a 32-byte big-endian number in the mpint format. */
  void hashMpint(tinytls::Sha256 &h, const uint8_t value[32]) const {
    size_t skip = 0;
    while (skip < 32 && value[skip] == 0) skip++;
    uint8_t prefix[5] = {0};
    bool sign = skip < 32 && (value[skip] & 0x80) != 0;
    writeU32(prefix, (uint32_t)(32 - skip + (sign ? 1 : 0)));
    h.update(prefix, sign ? 5 : 4);
    h.update(value + skip, 32 - skip);
  }

  void onKexInit(PacketReader &r, uint32_t seq) {
    r.raw(16);
    Bytes kex = r.string();
    Bytes host_key = r.string();
    Bytes cipher_out = r.string();
    Bytes cipher_in = r.string();
    r.string();  // MAC names: not used with this cipher
    r.string();
    Bytes compression_out = r.string();
    Bytes compression_in = r.string();
    r.string();  // languages
    r.string();
    bool follows = r.boolean();
    r.u32();
    if (!r.ok()) {
      protocolError("invalid KEXINIT");
      return;
    }
    if (!(kex.listContains(kexName()) || kex.listContains(kexNameLibssh())) ||
        !host_key.listContains(TINYSSH_KEY_TYPE) || !cipher_out.listContains(cipherName()) ||
        !cipher_in.listContains(cipherName()) || !compression_out.listContains("none") ||
        !compression_in.listContains("none")) {
      fail(SSHError::NoCommonAlgorithm, ReasonKeyExchangeFailed, "no common algorithm");
      return;
    }
    if (!have_session_id_) {
      strict_ = kex.listContains(role_ == Role::Client ? "kex-strict-s-v00@openssh.com"
                                                       : "kex-strict-c-v00@openssh.com");
      if (strict_ && seq != 0) {
        protocolError("KEXINIT is not the first packet");
        return;
      }
    }
    skip_guess_ = follows && !(kex.listStartsWith(kexName()) && host_key.listStartsWith(TINYSSH_KEY_TYPE));

    if (!kex_active_) {  // started by the peer
      kex_start_ = millis();
      if (!sendKexInit()) return;
    }
    have_peer_kexinit_ = true;

    // Begin the exchange hash: versions and KEXINIT messages, those of the client first
    static const char version[] = "SSH-2.0-" TINYSSH_SOFTWARE_NAME;
    const uint8_t *own_version = (const uint8_t *)version;
    const uint8_t *peer_version = (const uint8_t *)peer_version_;
    hash_.reset();
    buildKexInit();
    if (role_ == Role::Client) {
      hashString(hash_, own_version, sizeof(version) - 1);
      hashString(hash_, peer_version, peer_version_len_);
      hashString(hash_, writer_.data(), writer_.length());
      hashString(hash_, r.data(), r.position() + r.remaining());
    } else {
      hashString(hash_, peer_version, peer_version_len_);
      hashString(hash_, own_version, sizeof(version) - 1);
      hashString(hash_, r.data(), r.position() + r.remaining());
      hashString(hash_, writer_.data(), writer_.length());
    }

    expect_ecdh_ = true;
    if (role_ == Role::Client) {
      if (!makeEphemeralKey()) return;
      begin(MsgKexEcdhInit).string(ephemeral_public_, 32);
      send();
    }
  }

  bool makeEphemeralKey() {
    if (!rng_.random(ephemeral_, sizeof(ephemeral_))) {
      close(SSHError::RandomFailed);
      return false;
    }
    tinytls::X25519 x;
    return x.publicKey(ephemeral_, ephemeral_public_) ||
           fail(SSHError::KeyExchangeFailed, ReasonKeyExchangeFailed, "key generation failed");
  }

  /** Computes the shared secret, the exchange hash and the keys. */
  bool computeKeys(const uint8_t host_key[32], const uint8_t client_public[32],
                   const uint8_t server_public[32], const uint8_t peer_public[32], uint8_t exchange_hash[32]) {
    uint8_t shared[32];
    tinytls::X25519 x;
    bool ok = x.scalarmult(shared, ephemeral_, peer_public);
    tinytls::secureWipe(ephemeral_, sizeof(ephemeral_));
    if (!ok) return fail(SSHError::KeyExchangeFailed, ReasonKeyExchangeFailed, "invalid public key");
    uint8_t blob[KeyFormat::BlobSize];
    KeyFormat::toBlob(host_key, blob);
    hashString(hash_, blob, sizeof(blob));
    hashString(hash_, client_public, 32);
    hashString(hash_, server_public, 32);
    hashMpint(hash_, shared);
    hash_.finish(exchange_hash);
    if (!have_session_id_) {
      memcpy(session_id_, exchange_hash, 32);
      have_session_id_ = true;
    }
    deriveKey(shared, exchange_hash, 'C', role_ == Role::Client ? next_tx_key_ : next_rx_key_);
    deriveKey(shared, exchange_hash, 'D', role_ == Role::Client ? next_rx_key_ : next_tx_key_);
    tinytls::secureWipe(shared, sizeof(shared));
    expect_ecdh_ = false;
    return true;
  }

  void deriveKey(const uint8_t shared[32], const uint8_t exchange_hash[32], char letter, uint8_t key[64]) const {
    tinytls::Sha256 h;
    hashMpint(h, shared);
    h.update(exchange_hash, 32);
    h.update((const uint8_t *)&letter, 1);
    h.update(session_id_, 32);
    h.finish(key);
    h.reset();
    hashMpint(h, shared);
    h.update(exchange_hash, 32);
    h.update(key, 32);
    h.finish(key + 32);
  }

  void onEcdhInit(PacketReader &r) {
    Bytes peer = r.string();
    const tinytls::Ed25519 *key = hostKey();
    uint8_t host_public[32], exchange_hash[32], signature[64];
    if (!r.ok() || peer.len != 32 || key == nullptr || !key->publicKey(host_public)) {
      fail(SSHError::KeyExchangeFailed, ReasonKeyExchangeFailed, "invalid key exchange");
      return;
    }
    if (!makeEphemeralKey() ||
        !computeKeys(host_public, peer.data, ephemeral_public_, peer.data, exchange_hash)) {
      return;
    }
    key->sign(exchange_hash, sizeof(exchange_hash), signature);
    uint8_t blob[KeyFormat::BlobSize];
    KeyFormat::toBlob(host_public, blob);
    PacketWriter &w = begin(MsgKexEcdhReply);
    w.string(blob, sizeof(blob)).string(ephemeral_public_, 32);
    w.u32(4 + 11 + 4 + 64).string(TINYSSH_KEY_TYPE).string(signature, 64);
    if (send()) sendNewKeys();
  }

  void onEcdhReply(PacketReader &r) {
    Bytes blob = r.string();
    Bytes peer = r.string();
    Bytes signature = r.string();
    PacketReader s(signature.data, signature.len);
    Bytes type = s.string();
    Bytes value = s.string();
    uint8_t host_public[32], exchange_hash[32];
    if (!r.ok() || !s.ok() || peer.len != 32 || value.len != 64 || !type.equals(TINYSSH_KEY_TYPE) ||
        !KeyFormat::fromBlob(blob, host_public)) {
      fail(SSHError::KeyExchangeFailed, ReasonKeyExchangeFailed, "invalid key exchange");
      return;
    }
    const bool first = !have_session_id_;
    if (!computeKeys(host_public, ephemeral_public_, peer.data, peer.data, exchange_hash)) return;
    tinytls::Ed25519 ed;
    if (!ed.verify(host_public, exchange_hash, sizeof(exchange_hash), value.data)) {
      fail(SSHError::KeyExchangeFailed, ReasonKeyExchangeFailed, "invalid host key signature");
      return;
    }
    // The key must not change during a connection
    bool trusted = first ? onHostKey(host_public) : memcmp(host_public, host_public_, 32) == 0;
    if (!trusted) {
      fail(SSHError::HostKeyRejected, ReasonHostKeyNotVerifiable, "host key not trusted");
      return;
    }
    memcpy(host_public_, host_public, 32);
    sendNewKeys();
  }

  void sendNewKeys() {
    begin(MsgNewKeys);
    if (!send()) return;
    tx_cipher_.setKey(next_tx_key_);
    tinytls::secureWipe(next_tx_key_, sizeof(next_tx_key_));
    tx_bytes_ = 0;
    if (strict_) tx_seq_ = 0;
    have_next_keys_ = true;
  }

  void onNewKeys() {
    rx_cipher_.setKey(next_rx_key_);
    tinytls::secureWipe(next_rx_key_, sizeof(next_rx_key_));
    rx_bytes_ = 0;
    if (strict_) rx_seq_ = 0;
    have_next_keys_ = false;
    have_peer_kexinit_ = false;
    kex_active_ = false;
    kex_count_++;
    TINYSSH_LOGD("key exchange complete");
    sendDeferred();
  }

  ::Client *net_ = nullptr;
  SSHError error_ = SSHError::None;
  bool closing_ = false;

  // receiving
  uint8_t rx_[4 + TINYSSH_MAX_PACKET_SIZE + PacketCipher::TagSize];
  size_t rx_have_ = 0;  ///< Bytes in rx_.
  size_t rx_len_ = 0;   ///< Length of the current packet, or 0 if it is not known yet.
  uint32_t rx_seq_ = 0;
  uint32_t rx_bytes_ = 0;
  uint32_t last_received_ = 0;
  PacketCipher rx_cipher_;

  // sending
  uint8_t tx_[PayloadOffset + MaxPayload + MaxPadding + PacketCipher::TagSize];
  PacketWriter writer_{tx_ + PayloadOffset, 0};
  uint32_t tx_seq_ = 0;
  uint32_t tx_bytes_ = 0;
  PacketCipher tx_cipher_;
  uint8_t deferred_[DeferredSize];
  size_t deferred_len_ = 0;

  // version
  char peer_version_[MaxVersion + 1];
  size_t peer_version_len_ = 0;
  bool have_version_ = false;
  int banner_lines_ = 0;

  // key exchange
  bool kex_active_ = false;         ///< Our KEXINIT was sent, the exchange is not complete.
  bool have_peer_kexinit_ = false;  ///< The peer sent KEXINIT, but not NEWKEYS yet.
  bool expect_ecdh_ = false;
  bool have_next_keys_ = false;
  bool skip_guess_ = false;
  bool strict_ = false;
  bool have_session_id_ = false;
  uint32_t kex_start_ = 0;
  uint32_t kex_count_ = 0;
  uint8_t cookie_[16];
  uint8_t ephemeral_[32];
  uint8_t ephemeral_public_[32];
  uint8_t host_public_[32];
  uint8_t next_rx_key_[PacketCipher::KeySize];
  uint8_t next_tx_key_[PacketCipher::KeySize];
  uint8_t session_id_[32];
  tinytls::Sha256 hash_;
};

}  // namespace tinyssh
