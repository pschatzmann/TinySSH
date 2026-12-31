/**
 * @file TinySSHClient.h
 * SSH client for Arduino.
 */
#pragma once

#include <Client.h>
#include <TinyTLS.h>
#include "TinySSHConfig.h"
#include "tinyssh/connection.h"
#include "tinyssh/memory.h"
#include "tinyssh/no_delay.h"

namespace tinyssh {

/** @brief Client side of an SSH connection: host key check, login (RFC 4252) and requests. */
class SSHClientSession : public SSHConnection {
 public:
  /// Decides if a host key is trusted. Gets the fingerprint ("SHA256:...")
  typedef bool (*HostKeyCallback)(const char *fingerprint);

  /// How the host key of the server is checked
  enum class HostKeyCheck { Reject, Insecure, PublicKey, Fingerprint, Callback };

  /// Settings, which are owned by the TinySSHClient
  struct Settings {
    HostKeyCheck check = HostKeyCheck::Reject;  ///< How the server is checked.
    uint8_t expected[32] = {0};  ///< Public key or its hash.
    HostKeyCallback callback = nullptr;  ///< Used by HostKeyCheck::Callback.
    char fingerprint[KeyFormat::FingerprintSize] = {0};  ///< Of the last server.
    tinytls::Ed25519 key;  ///< Private key of the user.
  };

  /** Creates a session. */
  SSHClientSession(tinytls::Drbg &rng, Settings &settings) : SSHConnection(Role::Client, rng), settings_(settings) {}

  /** Waits until the condition is true. Returns false if the connection ends or after the timeout. */
  template <typename Condition>
  bool wait(uint32_t timeout, Condition done) {
    uint32_t start = millis();
    while (alive()) {
      poll(1);
      if (done()) return true;
      if (millis() - start > timeout) {
        fail(SSHError::Timeout, ReasonByApplication, "no answer");
        return false;
      }
      delay(1);
    }
    return false;
  }

  /** True if the command fits into a message together with its header of 18 bytes, or 23 for a subsystem. */
  static bool fits(const char *command, bool subsystem) {
    return strlen(command) + (subsystem ? 23 : 18) <= MaxPayload;
  }

  /** Waits for the end of a key exchange, during which only short messages can be sent. */
  bool ready(uint32_t timeout) {
    return !exchangingKeys() || wait(timeout, [this]() { return !exchangingKeys(); });
  }

  /** Logs in with the key and then with the password. */
  bool login(const char *user, const char *password, uint32_t timeout) {
    if (!wait(timeout, [this]() { return encrypted() && !exchangingKeys(); })) return false;
    begin(MsgServiceRequest).string("ssh-userauth");
    send();
    if (!wait(timeout, [this]() { return service_accepted_; })) return false;
    uint8_t pub[32];
    if (settings_.key.publicKey(pub)) {
      if (!ready(timeout)) return false;
      requestWithKey(user, pub);
      if (!waitForLogin(timeout)) return false;
    }
    const bool has_password = password != nullptr && *password != 0;
    if (!authenticated_ && has_password) {
      if (!ready(timeout)) return false;
      beginRequest(user, "password").boolean(false).string(password);
      login_pending_ = send();
      if (!waitForLogin(timeout)) return false;
    }
    if (!authenticated_ && has_password && interactive_) {
      // Some servers ask for the password this way only
      password_ = password;
      beginRequest(user, "keyboard-interactive").string("").string("");
      login_pending_ = send();
      bool ok = waitForLogin(timeout);
      password_ = nullptr;
      if (!ok) return false;
    }
    if (authenticated_) return true;
    return fail(SSHError::AuthenticationFailed, ReasonNoMoreAuthMethods, "login refused");
  }

  /** Opens a channel and starts a command, or a shell if command is nullptr. */
  bool startChannel(const char *command, bool terminal, uint32_t timeout, bool subsystem = false) {
    if (!authenticated_ || !alive()) return false;
    closeChannel();
    if (!wait(timeout, [this]() { return channelClosed(); })) return false;
    exit_status_ = -1;
    openChannel();
    skip_error_output_ = subsystem;  // it must not be mixed with the data of a protocol
    if (!wait(timeout, [this]() { return channel_ != Channel::Opening; }) || channelClosed()) return false;
    if (terminal) {
      begin(MsgChannelRequest).u32(remote_id_).string("pty-req").boolean(true);
      writer().string("vt100").u32(80).u32(24).u32(0).u32(0).string((const uint8_t *)"\0", 1);
      if (!request(timeout)) return false;
    }
    if (!ready(timeout)) return false;
    begin(MsgChannelRequest).u32(remote_id_).string(command == nullptr ? "shell" : subsystem ? "subsystem" : "exec").boolean(true);
    if (command != nullptr) writer().string(command);
    if (request(timeout)) return true;
    closeChannel();
    return false;
  }

  /** Exit status of the last command, or -1 if the server did not send it. */
  int exitStatus() const { return exit_status_; }
  /** True after the login. */
  bool authenticated() const { return authenticated_; }

 protected:
  bool onHostKey(const uint8_t pub[32]) override {
    KeyFormat::fingerprint(pub, settings_.fingerprint);
    TINYSSH_LOGI("host key: %s", settings_.fingerprint);
    uint8_t digest[32];
    switch (settings_.check) {
      case HostKeyCheck::Insecure: return true;
      case HostKeyCheck::PublicKey: return memcmp(pub, settings_.expected, 32) == 0;
      case HostKeyCheck::Fingerprint:
        KeyFormat::hash(pub, digest);
        return memcmp(digest, settings_.expected, 32) == 0;
      case HostKeyCheck::Callback: return settings_.callback(settings_.fingerprint);
      case HostKeyCheck::Reject: break;
    }
    TINYSSH_LOGE("call setHostKey() with the host key of the server");
    return false;
  }

  bool onMessage(uint8_t type, PacketReader &r) override {
    if (type == MsgServiceAccept) {
      service_accepted_ = true;
      return true;
    }
    if (type == MsgUserauthBanner) return true;
    if (type >= MsgUserauthRequest && type < MsgGlobalRequest) {
      if (login_pending_) return onLoginMessage(type, r);
      if (!authenticated_) protocolError("unexpected login message");
      return true;
    }
    // The global request with the host keys can follow the login directly
    if (!authenticated_) {
      protocolError("not logged in");
      return true;
    }
    return onConnectionMessage(type, r);
  }

  bool onChannelRequest(Bytes type, PacketReader &r) override {
    if (!type.equals("exit-status")) return false;
    exit_status_ = (int)r.u32();
    return true;
  }

  void onChannelReply(bool ok) override {
    reply_ok_ = ok;
    reply_pending_ = false;
  }

 private:
  PacketWriter &beginRequest(const char *user, const char *method) {
    return begin(MsgUserauthRequest).string(user).string("ssh-connection").string(method);
  }

  bool waitForLogin(uint32_t timeout) {
    return wait(timeout, [this]() { return !login_pending_; });
  }

  /** Sends a channel request and waits for the answer. */
  bool request(uint32_t timeout) {
    reply_pending_ = true;
    reply_ok_ = false;
    send();
    return wait(timeout, [this]() { return !reply_pending_ || channelClosed(); }) && !reply_pending_ && reply_ok_;
  }

  void requestWithKey(const char *user, const uint8_t pub[32]) {
    uint8_t blob[KeyFormat::BlobSize];
    KeyFormat::toBlob(pub, blob);
    PacketWriter &message = beginRequest(user, "publickey");
    message.boolean(true).string(TINYSSH_KEY_TYPE).string(blob, sizeof(blob));
    // The signature covers the session identifier and the message up to here
    uint8_t text[4 + 32 + TINYSSH_MAX_USER_LENGTH + 160], signature[64];
    PacketWriter w(text, sizeof(text));
    w.string(sessionId(), 32).raw(message.data(), message.length());
    if (!w.ok()) return;
    settings_.key.sign(text, w.length(), signature);
    message.u32(4 + 11 + 4 + 64).string(TINYSSH_KEY_TYPE).string(signature, 64);
    login_pending_ = send();
  }

  bool onLoginMessage(uint8_t type, PacketReader &r) {
    if (type == MsgUserauthSuccess) {
      authenticated_ = true;
      login_pending_ = false;
    } else if (type == MsgUserauthFailure) {
      interactive_ = r.string().listContains("keyboard-interactive");
      login_pending_ = false;
    } else if (type == MsgUserauthInfoRequest && password_ != nullptr) {
      r.string();
      r.string();
      r.string();
      uint32_t prompts = r.u32();
      bool echo = false;
      if (prompts == 1) {
        r.string();
        echo = r.boolean();
      }
      // Only a single hidden question can be about the password
      bool answer = prompts == 1 && r.ok() && !echo && !answered_;
      if (prompts > 1 || (prompts == 1 && !answer)) {
        login_pending_ = false;
        return true;
      }
      begin(MsgUserauthInfoResponse).u32(prompts);
      if (answer) {
        writer().string(password_);
        answered_ = true;
      }
      send();
    } else {
      protocolError("unexpected login message");
    }
    return true;
  }

  Settings &settings_;
  const char *password_ = nullptr;
  int exit_status_ = -1;
  bool service_accepted_ = false;
  bool authenticated_ = false;
  bool login_pending_ = false;
  bool interactive_ = false;
  bool answered_ = false;
  bool reply_pending_ = false;
  bool reply_ok_ = false;
};

}  // namespace tinyssh

/**
 * @brief SSH client over any Arduino network client, e.g. WiFiClient or EthernetClient.
 *
 * The class is an Arduino Client itself: after execute() or shell() the output of the server
 * is read with available() and read(), and input is sent with write() and print(). Output
 * is buffered until the buffer is full, or until flush(), available() or read() is called.
 *
 * @code
 * WiFiClient wifi;
 * TinySSHClient client(wifi);
 *
 * client.setHostKey("SHA256:...");
 * if (client.connect("192.168.1.10", 22, "user", "password")) {
 *   client.execute("uptime", Serial);
 *   client.stop();
 * }
 * @endcode
 */
class TinySSHClient : public Client {
 public:
  /// Callback which decides if a host key is trusted
  typedef tinyssh::SSHClientSession::HostKeyCallback HostKeyCallback;

  /// Constructor that expects the network client, which must outlive this object
  template <class NetClient>
  TinySSHClient(NetClient &client) : net_(client), set_no_delay_(&setNoDelayOf<NetClient>) {}

  ~TinySSHClient() { stop(); }

  TinySSHClient(const TinySSHClient &) = delete;
  TinySSHClient &operator=(const TinySSHClient &) = delete;

  // ------------------------------------------------------------ setup

  /// Defines the trusted host key: a fingerprint ("SHA256:...") or a public key ("ssh-ed25519 AAAA...")
  bool setHostKey(const char *key) {
    settings_.check = Check::Reject;
    if (key == nullptr) return false;
    if (strncmp(key, "SHA256:", 7) == 0) {
      size_t len = 0;
      if (!tinyssh::Base64Codec::decode(key + 7, settings_.expected, 32, len, true) || len != 32) return false;
      settings_.check = Check::Fingerprint;
      return true;
    }
    if (!tinyssh::KeyFormat::fromText(key, settings_.expected)) return false;
    settings_.check = Check::PublicKey;
    return true;
  }

  /// Defines a callback that decides if a host key is trusted
  void setHostKeyCallback(HostKeyCallback cb) {
    settings_.callback = cb;
    settings_.check = cb == nullptr ? Check::Reject : Check::Callback;
  }

  /// Accepts any host key. An attacker in the network can then read the password and all data
  void setInsecure() { settings_.check = Check::Insecure; }

  /// Defines the user for connect(host, port). The texts must remain valid
  void setUser(const char *user, const char *password = nullptr) {
    user_ = user;
    password_ = password;
  }

  /// Creates a new key for the login. Store the result and provide it with setPrivateKey() after a restart
  bool createPrivateKey(uint8_t seed[32]) {
    if (!seedRandom() || !rng_.random(seed, 32)) return false;
    setPrivateKey(seed);
    return true;
  }

  /// Defines the key for the login: the 32 bytes from createPrivateKey()
  void setPrivateKey(const uint8_t seed[32]) { settings_.key.setKey(seed); }

  /// Defines the key for the login: the text of an OpenSSH private key file (ed25519, no passphrase)
  bool setPrivateKeyText(const char *text) {
    uint8_t seed[32];
    if (!tinyssh::KeyFormat::fromPrivateText(text, seed)) return false;
    setPrivateKey(seed);
    tinytls::secureWipe(seed, sizeof(seed));
    return true;
  }

  /// Public key of the login for the file authorized_keys, or an empty string
  const char *publicKey() {
    uint8_t pub[32];
    if (!settings_.key.publicKey(pub)) return "";
    tinyssh::KeyFormat::toText(pub, public_text_);
    return public_text_;
  }

  /// Adds a random source: needed for boards without a hardware random generator
  bool addEntropySource(tinytls::EntropySource &source) { return entropy_.addSource(&source); }

  /// Defines how long to wait for an answer of the server in ms (default 30000)
  void setResponseTimeout(uint32_t ms) { timeout_ = ms; }

  // ------------------------------------------------------------ connection

  /// Connects and logs in with the password and with the private key, if one is defined
  bool connect(const char *host, uint16_t port, const char *user, const char *password = nullptr) {
    setUser(user, password);
    return connect(host, port) != 0;
  }

  /// Connects and logs in with the user from setUser()
  int connect(const char *host, uint16_t port) override {
    stop();
    return prepare() && opened(net_.connect(host, port)) ? 1 : 0;
  }

  /// Connects and logs in with the user from setUser()
  int connect(IPAddress ip, uint16_t port) override {
    stop();
    return prepare() && opened(net_.connect(ip, port)) ? 1 : 0;
  }

  /// Closes the connection
  void stop() override {
    if (session_ == nullptr) return;
    session_->channelFlush();
    session_->disconnect();
    tinyssh::deleteObject(session_);
  }

  /// True while commands can be executed
  bool loggedIn() { return session_ != nullptr && session_->alive() && session_->authenticated(); }

  /// True while the command or shell is running or has unread output. Without a command: see loggedIn()
  uint8_t connected() override {
    if (!started_) return loggedIn();
    return available() > 0 || (session_ != nullptr && !session_->inputEnded());
  }
  /// Same as connected()
  operator bool() override { return connected(); }

  /// The last error
  tinyssh::SSHError lastError() const {
    if (session_ != nullptr && session_->error() != tinyssh::SSHError::None) return session_->error();
    return error_;
  }

  /// Text of the last error
  const char *errorText() const { return tinyssh::errorString(lastError()); }

  /// Fingerprint of the last server ("SHA256:..."), also if it was rejected
  const char *hostKeyFingerprint() const { return settings_.fingerprint; }

  // ------------------------------------------------------------ commands

  /// Starts a command on the server. Read the output from this object
  bool execute(const char *command) { return command != nullptr && startChannel(command, false); }

  /// Executes a command and prints its output. Returns the exit status, or -1 after an error
  int execute(const char *command, Print &out) {
    if (!execute(command)) return -1;
    session_->sendEof();  // there is no input
    uint8_t buffer[64];
    while (connected()) {
      int n = read(buffer, sizeof(buffer));
      if (n > 0) {
        out.write(buffer, (size_t)n);
      } else {
        delay(1);
      }
    }
    // The exit status can follow the end of the output
    if (session_->alive()) session_->wait(timeout_, [this]() { return session_->channelClosed(); });
    return session_->exitStatus();
  }

  /// Starts a shell on the server. The output contains echo and prompts if a terminal is requested
  bool shell(bool terminal = true) { return startChannel(nullptr, terminal); }

  /// Starts a subsystem of the server, e.g. "sftp": see TinySFTPClient
  bool subsystem(const char *name) { return name != nullptr && startChannel(name, false, true); }

  /// Tells the command that there is no more input
  void sendEof() {
    if (session_ != nullptr) session_->sendEof();
  }

  /// Exit status of the last command, or -1 if it is not known (yet)
  int exitStatus() {
    if (session_ == nullptr) return -1;
    session_->poll();
    return session_->exitStatus();
  }

  // ------------------------------------------------------------ data

  /// Number of bytes that can be read
  int available() override {
    if (session_ == nullptr) return 0;
    update();
    return (int)session_->channelAvailable();
  }
  /// Reads a byte, or returns -1
  int read() override { return available() > 0 ? session_->channelRead() : -1; }
  /// Reads up to size bytes. Returns their number, or -1 if there are none
  int read(uint8_t *data, size_t size) override {
    return available() > 0 ? (int)session_->channelRead(data, size) : -1;
  }
  /// Returns the next byte without removing it, or -1
  int peek() override { return available() > 0 ? session_->channelPeek() : -1; }
  /// Writes a byte
  size_t write(uint8_t c) override { return write(&c, 1); }
  /// Writes bytes
  size_t write(const uint8_t *data, size_t size) override {
    return session_ == nullptr ? 0 : session_->channelWrite(data, size);
  }
  using Print::write;
  /// Sends the buffered data
  void flush() override {
    if (session_ != nullptr) session_->channelFlush();
  }

 private:
  typedef tinyssh::SSHClientSession::HostKeyCheck Check;

  /** The base class Client does not have the method, so the type of the constructor is used. */
  template <class NetClient>
  static void setNoDelayOf(Client &client) {
    tinyssh::NoDelay<NetClient>::apply(static_cast<NetClient &>(client));
  }

  /** Sends the buffer, and gets new data if everything was read. */
  void update() {
    session_->channelFlush();
    if (session_->channelAvailable() > 0) return;
    session_->poll();
    if (session_->authenticated()) session_->keepAlive();
  }

  bool seedRandom() {
    if (rng_.seeded() || rng_.seed(entropy_)) return true;
    TINYSSH_LOGE("no random source: call addEntropySource()");
    error_ = tinyssh::SSHError::RandomFailed;
    return false;
  }

  bool prepare() {
    error_ = tinyssh::SSHError::None;
    started_ = false;
    settings_.fingerprint[0] = 0;
    if (user_ == nullptr || strlen(user_) > TINYSSH_MAX_USER_LENGTH) {
      error_ = tinyssh::SSHError::AuthenticationFailed;
      return false;
    }
    return seedRandom();
  }

  bool opened(int connected) {
    if (connected != 1) {  // some libraries return negative error codes
      error_ = tinyssh::SSHError::ConnectFailed;
      return false;
    }
    set_no_delay_(net_);
    session_ = tinyssh::createObject<tinyssh::SSHClientSession>(rng_, settings_);
    if (session_ == nullptr) {
      TINYSSH_LOGE("not enough memory");
      error_ = tinyssh::SSHError::ConnectFailed;
      net_.stop();
      return false;
    }
    return session_->start(net_) && session_->login(user_, password_, timeout_);
  }

  bool startChannel(const char *command, bool terminal, bool subsystem = false) {
    if (session_ == nullptr) return false;
    if (command != nullptr && !tinyssh::SSHClientSession::fits(command, subsystem)) {
      error_ = tinyssh::SSHError::CommandTooLong;
      return false;
    }
    error_ = tinyssh::SSHError::None;
    started_ = session_->startChannel(command, terminal, timeout_, subsystem);
    if (!started_ && session_->alive()) error_ = tinyssh::SSHError::ChannelFailed;
    return started_;
  }

  Client &net_;
  void (*set_no_delay_)(Client &);
  tinytls::Entropy entropy_;
  tinytls::Drbg rng_;
  tinyssh::SSHClientSession::Settings settings_;
  tinyssh::SSHClientSession *session_ = nullptr;
  tinyssh::SSHError error_ = tinyssh::SSHError::None;
  const char *user_ = nullptr;
  const char *password_ = nullptr;
  uint32_t timeout_ = 30000;
  bool started_ = false;
  char public_text_[tinyssh::KeyFormat::PublicTextSize] = {0};
};
