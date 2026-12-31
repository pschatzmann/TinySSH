/**
 * @file server_session.h
 * One client connection of an SSH server: login (RFC 4252), shell and command execution.
 */
#pragma once

#include <Stream.h>
#include <stdlib.h>
#include "connection.h"
#include "memory.h"
#include "subsystem.h"

namespace tinyssh {

/** @brief Checks the logins of a server. */
class SSHAuthenticator {
 public:
  /** True if a login with password is possible. */
  virtual bool hasPasswords() const = 0;
  /** True if a login with a public key is possible. */
  virtual bool hasKeys() const = 0;
  /** Checks a user and password. */
  virtual bool checkPassword(const char *user, const char *password) = 0;
  /** Checks if a user can log in with an Ed25519 key. */
  virtual bool checkKey(const char *user, const uint8_t pub[32]) = 0;

 protected:
  ~SSHAuthenticator() {}
};

/**
 * @brief One client connection of an SSH server.
 *
 * The session is a Stream: a command prints its result to it, and it can read input of the
 * user. Output is buffered until the command ends, the buffer is full or flush() is called.
 */
class SSHServerSession : public SSHConnection, public Stream {
 public:
  /** Creates a session. line_size is the maximum length of a command line. */
  SSHServerSession(tinytls::Drbg &rng, const tinytls::Ed25519 &host_key, SSHAuthenticator &authenticator,
                   const char *prompt, int line_size)
      : SSHConnection(Role::Server, rng),
        host_key_(host_key),
        authenticator_(authenticator),
        prompt_(prompt),
        line_((char *)malloc(line_size > 0 ? line_size : 1)),
        line_size_(line_ != nullptr && line_size > 0 ? line_size : 1) {}

  ~SSHServerSession() {
    deleteObject(handler_);
    free(line_);
  }

  /** Defines the first element of the list with the available subsystems. */
  void setSubsystems(SSHSubsystem *first) { subsystems_ = first; }

  /** Starts the session on an open network connection. */
  bool begin(::Client &net) {
    start_ = millis();
    return line_ != nullptr && start(net);
  }

  /**
   * Processes received data. Returns the next complete command line, or nullptr. Call
   * commandDone() after the command was executed.
   */
  char *process() {
    poll();
    if (!alive()) return nullptr;
    if (!authenticated_) {
      if (millis() - start_ > TINYSSH_LOGIN_TIMEOUT_MS) {
        fail(SSHError::Timeout, ReasonByApplication, "login timeout");
      }
      return nullptr;
    }
    keepAlive();
    if (mode_ == Mode::Exec) {
      running_ = exec_pending_;
      return exec_pending_ ? line_ : nullptr;
    }
    if (mode_ == Mode::Subsystem) {
      running_ = true;  // no other channel can be opened while the handler is active
      const bool active = handler_->process(*this);
      running_ = false;
      if (!active || !channelOpen()) {
        deleteObject(handler_);
        exit(0);
      }
      return nullptr;
    }
    char *line = mode_ == Mode::Shell ? editLine() : nullptr;
    running_ = line != nullptr;
    return line;
  }

  /** Completes a command: sends the result to the client. */
  void commandDone(bool ok) {
    running_ = false;
    if (mode_ == Mode::Exec) {
      exec_pending_ = false;
      exit(ok ? 0 : 1);
      return;
    }
    line_len_ = 0;
    if (ending_) {
      exit(0);
    } else {
      printPrompt();
      flush();
    }
  }

  /** Ends the shell after the current command. */
  void logout() { ending_ = true; }

  /** The user who has logged in, or an empty string. */
  const char *user() const { return authenticated_ ? user_ : ""; }

  /** True if the user has logged in. */
  bool authenticated() const { return authenticated_ && alive(); }

  /** True if the client provides a terminal. */
  bool isTerminal() const { return terminal_; }

  // ------------------------------------------------------------ Stream

  /** Number of bytes that can be read. */
  int available() override {
    // Asking the network is slow, so do it only when all received bytes were read
    if (channelAvailable() == 0) receive();
    return (int)channelAvailable();
  }
  /** Reads a byte, or returns -1. */
  int read() override {
    if (channelAvailable() == 0) receive();
    return channelRead();
  }
  /** Returns the next byte without removing it, or -1. */
  int peek() override {
    if (channelAvailable() == 0) receive();
    return channelPeek();
  }
  /** Writes a byte. On a terminal a new line also returns to the first column. */
  size_t write(uint8_t c) override {
    if (terminal_ && c == '\n' && last_out_ != '\r') {
      const uint8_t cr = '\r';
      channelWrite(&cr, 1);
    }
    last_out_ = c;
    return channelWrite(&c, 1);
  }
  /** Writes bytes. */
  size_t write(const uint8_t *data, size_t len) override {
    size_t n = 0;
    while (n < len && write(data[n]) == 1) n++;
    return n;
  }
  using Print::write;
  /** Sends the buffered output. */
  void flush() override { channelFlush(); }

 protected:
  const tinytls::Ed25519 *hostKey() const override { return &host_key_; }

  bool onMessage(uint8_t type, PacketReader &r) override {
    if (type == MsgServiceRequest) {
      Bytes name = r.string();
      if (!r.ok()) return true;
      if (!name.equals("ssh-userauth")) {
        fail(SSHError::ProtocolError, ReasonServiceNotAvailable, "unknown service");
        return true;
      }
      service_requested_ = true;
      SSHTransport::begin(MsgServiceAccept).string("ssh-userauth");
      send();
      return true;
    }
    if (type == MsgUserauthRequest && service_requested_) {
      if (!authenticated_) onLogin(r);  // later requests are ignored
      return true;
    }
    if (!authenticated_) {
      protocolError("not logged in");
      return true;
    }
    return onConnectionMessage(type, r);
  }

  /** A command can outlive its channel. It uses line_, so a new one must wait for its end. */
  bool allowChannel() override { return !ending_ && !running_; }

  void onChannelOpened() override {
    deleteObject(handler_);
    mode_ = Mode::None;
    terminal_ = false;
    exec_pending_ = false;
    line_len_ = 0;
    line_too_long_ = false;
    last_out_ = 0;
    escape_ = 0;
  }

  bool onChannelRequest(Bytes type, PacketReader &r) override {
    if (type.equals("pty-req") && mode_ == Mode::None) {
      terminal_ = true;
      return true;
    }
    if (type.equals("shell") && mode_ == Mode::None) {
      mode_ = Mode::Shell;
      greet_ = true;
      return true;
    }
    if (type.equals("exec") && mode_ == Mode::None) {
      Bytes command = r.string();
      if (!r.ok() || !command.copyTo(line_, line_size_)) return false;
      mode_ = Mode::Exec;
      exec_pending_ = true;
      return true;
    }
    if (type.equals("subsystem") && mode_ == Mode::None) {
      Bytes name = r.string();
      if (!r.ok()) return false;
      for (SSHSubsystem *s = subsystems_; s != nullptr; s = s->next_) {
        if (!name.equals(s->name_)) continue;
        handler_ = s->createHandler(user_);
        if (handler_ == nullptr) return false;
        TINYSSH_LOGI("subsystem: %s", s->name_);
        mode_ = Mode::Subsystem;
        return true;
      }
      return false;
    }
    return type.equals("window-change") || type.equals("signal");
  }

 private:
  enum class Mode { None, Shell, Exec, Subsystem };

  // ------------------------------------------------------------ login

  void onLogin(PacketReader &r) {
    Bytes user = r.string();
    Bytes service = r.string();
    Bytes method = r.string();
    if (!r.ok()) return;
    if (!service.equals("ssh-connection")) {
      fail(SSHError::ProtocolError, ReasonServiceNotAvailable, "unknown service");
      return;
    }
    bool ok = false;
    if (user.copyTo(user_, sizeof(user_))) {
      if (method.equals("password") && authenticator_.hasPasswords()) {
        ok = loginWithPassword(r);
      } else if (method.equals("publickey") && authenticator_.hasKeys()) {
        bool answered = false;
        ok = loginWithKey(r, answered);
        if (answered) return;
      }
    } else {
      user_[0] = 0;
    }
    if (ok) {
      authenticated_ = true;
      TINYSSH_LOGI("login of user '%s'", user_);
      SSHTransport::begin(MsgUserauthSuccess);
      send();
      return;
    }
    // A client asks with method "none" for the possible methods
    if (!method.equals("none")) {
      TINYSSH_LOGW("login refused for user '%s'", user_);
      if (++failures_ >= TINYSSH_MAX_AUTH_TRIES) {
        fail(SSHError::AuthenticationFailed, ReasonNoMoreAuthMethods, "too many failed logins");
        return;
      }
    }
    const bool keys = authenticator_.hasKeys(), passwords = authenticator_.hasPasswords();
    SSHTransport::begin(MsgUserauthFailure)
        .string(keys && passwords ? "publickey,password" : keys ? "publickey" : passwords ? "password" : "")
        .boolean(false);
    send();
  }

  bool loginWithPassword(PacketReader &r) {
    bool change = r.boolean();
    Bytes text = r.string();
    char password[TINYSSH_MAX_PASSWORD_LENGTH + 1];
    bool ok = r.ok() && !change && text.copyTo(password, sizeof(password)) &&
              authenticator_.checkPassword(user_, password);
    tinytls::secureWipe(password, sizeof(password));
    return ok;
  }

  bool loginWithKey(PacketReader &r, bool &answered) {
    bool signed_request = r.boolean();
    Bytes algorithm = r.string();
    Bytes blob = r.string();
    uint8_t pub[32];
    if (!r.ok() || !algorithm.equals(TINYSSH_KEY_TYPE) || !KeyFormat::fromBlob(blob, pub) ||
        !authenticator_.checkKey(user_, pub)) {
      return false;
    }
    if (!signed_request) {  // the client asks if the key is acceptable
      SSHTransport::begin(MsgUserauthInfoRequest).string(TINYSSH_KEY_TYPE).string(blob.data, blob.len);
      send();
      answered = true;
      return false;
    }
    // The signature covers the session identifier and the message up to here
    uint8_t text[4 + 32 + TINYSSH_MAX_USER_LENGTH + 160];
    PacketWriter w(text, sizeof(text));
    w.string(sessionId(), 32).raw(r.data(), r.position());
    Bytes signature = r.string();
    PacketReader s(signature.data, signature.len);
    bool type_ok = s.string().equals(TINYSSH_KEY_TYPE);
    Bytes value = s.string();
    if (!r.ok() || !s.ok() || !type_ok || value.len != 64 || !w.ok()) return false;
    tinytls::Ed25519 ed;
    return ed.verify(pub, text, w.length(), value.data);
  }

  // ------------------------------------------------------------ shell

  void printPrompt() {
    if (terminal_) print(prompt_);
  }

  /** Ends the current shell or command. */
  void exit(uint32_t status) {
    flush();
    if (channelOpen()) {
      SSHTransport::begin(MsgChannelRequest).u32(remote_id_).string("exit-status").boolean(false).u32(status);
      send();
    }
    closeChannel();
    mode_ = Mode::None;
    ending_ = false;
  }

  /** Processes the input of a shell. Returns a complete line, or nullptr. */
  char *editLine() {
    if (greet_) {
      greet_ = false;
      if (terminal_) println("Welcome to TinySSH - type 'help' for a list of commands");
      printPrompt();
      flush();
    }
    int c;
    bool echoed = false;
    while ((c = channelRead()) >= 0) {
      if (!terminal_) {
        if (c == '\n') {
          if (!line_too_long_) return endLine();
          rejectLine();
        } else if (c != '\r' && c != 0 && !addChar((char)c)) {
          line_too_long_ = true;
        }
        continue;
      }
      echoed = true;
      if (skipEscape(c)) continue;
      if (c == '\r' || c == '\n') {
        if (c == '\n' && last_in_ == '\r') {
          last_in_ = 0;
          continue;
        }
        last_in_ = (char)c;
        println();
        return endLine();
      }
      last_in_ = (char)c;
      if (c == 4 && line_len_ == 0) {  // Ctrl-D
        println();
        exit(0);
        return nullptr;
      } else if (c == 3) {  // Ctrl-C
        println("^C");
        line_len_ = 0;
        printPrompt();
      } else if (c == 8 || c == 127) {
        removeChar();
      } else if (c >= 32) {
        if (addChar((char)c)) {
          write((uint8_t)c);
        } else {
          write((uint8_t)7);  // the line is full
        }
      }
    }
    if (echoed) flush();
    if (inputEnded() && channelOpen()) {
      if (line_too_long_) {
        rejectLine();
      } else if (line_len_ > 0) {
        return endLine();
      }
      exit(0);
    }
    return nullptr;
  }

  /** Ignores cursor and function keys. */
  bool skipEscape(int c) {
    if (escape_ == 0) {
      if (c != 27) return false;
      escape_ = 1;
    } else if (escape_ == 1) {
      escape_ = (c == '[' || c == 'O') ? 2 : 0;
    } else if (c >= 0x40 && c <= 0x7E) {
      escape_ = 0;
    }
    return true;
  }

  bool addChar(char c) {
    if (c == 0 || line_len_ + 1 >= line_size_) return false;
    line_[line_len_++] = c;
    return true;
  }

  void removeChar() {
    if (line_len_ == 0) return;
    // remove all bytes of a UTF-8 character
    while (line_len_ > 1 && ((uint8_t)line_[line_len_ - 1] & 0xC0) == 0x80) line_len_--;
    line_len_--;
    print("\b \b");
  }

  /** A line that is not complete must not be executed. */
  void rejectLine() {
    line_too_long_ = false;
    line_len_ = 0;
    println("Error: the line is too long");
    flush();
  }

  char *endLine() {
    line_[line_len_] = 0;
    return line_;
  }

  /** Gets new input for a command. */
  void receive() {
    poll();
    keepAlive();
  }

  const tinytls::Ed25519 &host_key_;
  SSHAuthenticator &authenticator_;
  const char *prompt_;
  SSHSubsystem *subsystems_ = nullptr;
  SSHSubsystemHandler *handler_ = nullptr;
  char *line_;
  size_t line_size_;
  size_t line_len_ = 0;
  char user_[TINYSSH_MAX_USER_LENGTH + 1] = {0};
  uint32_t start_ = 0;
  int failures_ = 0;
  Mode mode_ = Mode::None;
  bool service_requested_ = false;
  bool authenticated_ = false;
  bool terminal_ = false;
  bool exec_pending_ = false;
  bool greet_ = false;
  bool ending_ = false;
  bool running_ = false;        ///< A command is executed
  bool line_too_long_ = false;  ///< Characters of the current line were lost
  uint8_t last_out_ = 0;
  char last_in_ = 0;
  uint8_t escape_ = 0;
};

}  // namespace tinyssh
