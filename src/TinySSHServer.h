/**
 * @file TinySSHServer.h
 * SSH server which executes your own commands.
 */
#pragma once

#include <TinyTLS.h>
#include "TinySSHConfig.h"
#include "tinyssh/commands.h"
#include "tinyssh/memory.h"
#include "tinyssh/no_delay.h"
#include "tinyssh/server_session.h"

/**
 * @brief A simple SSH server for Arduino. Call the addCommand method to register your
 * commands.
 *
 * The server needs at least one login: addUser(), addAuthorizedKey() or
 * setPasswordCallback(). The API corresponds to the TinyTelnetServer library.
 *
 * @code
 * WiFiServer wifi(22);
 * TinySSHServer<WiFiServer, WiFiClient> server(wifi);
 *
 * server.addUser("admin", "secret");
 * server.addCommand("led", led, " (on|off): Turns the LED on or off");
 * server.begin();         // in setup(), after the network was started
 * server.processCommand() // in loop()
 * @endcode
 *
 * @tparam Server Class of the network server, e.g. WiFiServer or EthernetServer
 * @tparam Client Class of the network client, e.g. WiFiClient or EthernetClient
 */
template <class Server, class Client>
class TinySSHServer : public tinyssh::CommandServer, private tinyssh::SSHAuthenticator {
 public:
  /// Callback which checks a user and password
  typedef bool (*PasswordCallback)(const char *user, const char *password, tinyssh::CommandServer *self);

  /// Constructor that expects the network server
  TinySSHServer(Server &server) : p_server(&server) {
    addCommand("help", cmd_help);
    addCommand("bye", cmd_bye, ": (no parameters) - Closes the session");
    addCommand("exit", cmd_bye, ": (no parameters) - Closes the session");
  }

  ~TinySSHServer() { end(); }

  TinySSHServer(const TinySSHServer &) = delete;
  TinySSHServer &operator=(const TinySSHServer &) = delete;

  /// Adds a user who can log in with a password. Only a hash of the password is stored
  bool addUser(const char *user, const char *password) {
    if (user == nullptr || password == nullptr || user_count >= TINYSSH_MAX_USERS) return false;
    size_t len = strlen(password);
    if (len == 0 || len > TINYSSH_MAX_PASSWORD_LENGTH) return false;
    User &entry = users[user_count];
    if (!copyName(entry.name, user)) return false;
    hashText(password, entry.password);
    user_count++;
    return true;
  }

  /// Adds a public key ("ssh-ed25519 AAAA...") that the user can log in with
  bool addAuthorizedKey(const char *user, const char *public_key) {
    if (user == nullptr || key_count >= TINYSSH_MAX_AUTHORIZED_KEYS) return false;
    Key &entry = keys[key_count];
    if (!copyName(entry.name, user) || !tinyssh::KeyFormat::fromText(public_key, entry.key)) return false;
    key_count++;
    return true;
  }

  /// Defines a callback that checks the users that were not added with addUser()
  void setPasswordCallback(PasswordCallback cb) { password_callback = cb; }

  /// Creates a new host key. Store the result and provide it with setHostKey() after a restart
  bool createHostKey(uint8_t seed[32]) {
    if (!seedRandom() || !rng.random(seed, 32)) return false;
    setHostKey(seed);
    return true;
  }

  /// Defines the host key: the 32 bytes from createHostKey()
  void setHostKey(const uint8_t seed[32]) { host_key.setKey(seed); }

  /// Defines the host key: the text of an OpenSSH private key file (ed25519, no passphrase)
  bool setHostKeyText(const char *text) {
    uint8_t seed[32];
    if (!tinyssh::KeyFormat::fromPrivateText(text, seed)) return false;
    setHostKey(seed);
    tinytls::secureWipe(seed, sizeof(seed));
    return true;
  }

  /// Fingerprint of the host key ("SHA256:..."), as displayed by the SSH clients
  const char *hostKeyFingerprint() {
    uint8_t pub[32];
    if (!host_key.publicKey(pub)) return "";
    tinyssh::KeyFormat::fingerprint(pub, fingerprint);
    return fingerprint;
  }

  /// Adds a random source: needed for boards without a hardware random generator
  bool addEntropySource(tinytls::EntropySource &source) { return entropy.addSource(&source); }

  /**
   * Adds a protocol, e.g. addSubsystem("sftp", sftp) with a TinySFTPServer. The name and the
   * object must remain valid. Each object can only be added once.
   */
  bool addSubsystem(const char *name, tinyssh::SSHSubsystem &subsystem) {
    if (name == nullptr || subsystem.name_ != nullptr) return false;
    subsystem.name_ = name;
    subsystem.next_ = subsystems;
    subsystems = &subsystem;
    return true;
  }

  /// Defines the prompt of the shell (default "> "). The text must remain valid
  void setPrompt(const char *text) { prompt = text; }

  /// Defines the delay in ms when no client has sent any command (default 0)
  void setNoConnectDelay(int delayMs) { no_connect_delay = delayMs; }

  /// Start the server. Returns false if there is no login or no random source
  bool begin() override {
    if (!hasPasswords() && !hasKeys()) {
      TINYSSH_LOGE("no login defined: call addUser() or addAuthorizedKey()");
      return false;
    }
    if (!seedRandom()) return false;
    uint8_t pub[32];
    if (!host_key.publicKey(pub)) {
      TINYSSH_LOGW("no host key defined: using a temporary key");
      uint8_t seed[32];
      if (!createHostKey(seed)) return false;
      tinytls::secureWipe(seed, sizeof(seed));
    }
    TINYSSH_LOGI("host key: %s", hostKeyFingerprint());
    p_server->begin();
    is_active = true;
    return true;
  }

  /// End the processing: closes the connections. This method does not call end on the
  /// server because this is not available for all server implementations. In a command or
  /// callback the connections are closed after it has returned
  void end() override {
    is_active = false;
    is_ending = is_processing;
    if (is_processing) return;
    closeAll();
  }

  /// Process the received data and commands: call in loop(). Returns true if a command was
  /// executed with success
  bool processCommand() override {
    if (!is_active || is_processing) return false;
    acceptClient();
    bool executed = false;
    bool result = false;
    for (auto &connection : connections) {
      if (connection == nullptr) continue;
      tinyssh::SSHServerSession &session = connection->session;
      // Callbacks and commands must not process other commands or delete the session
      is_processing = true;
      char *line = session.process();
      if (line != nullptr) {
        executed = true;
        bool ok = processLine(line, session);
        session.commandDone(ok);
        result = result || ok;
      }
      is_processing = false;
      if (is_ending) {
        closeAll();
        break;
      }
      if (!session.alive()) remove(connection);
    }
    if (!executed && no_connect_delay > 0) delay(no_connect_delay);
    return result;
  }

  /// Number of connections
  int count() {
    int result = 0;
    for (auto &connection : connections) {
      if (connection != nullptr) result++;
    }
    return result;
  }

  /// Number of connections with a logged in user
  int countActive() {
    int result = 0;
    for (auto &connection : connections) {
      if (connection != nullptr && connection->session.authenticated()) result++;
    }
    return result;
  }

  /// close callback: you can register it with addCommand under different names
  static bool cmd_bye(tinyssh::Str &cmd, tinyssh::Vector<tinyssh::Str> parameters, Print &out,
                      tinyssh::CommandServer *self) {
    (void)cmd;
    (void)parameters;
    (void)self;
    out.println("Bye");
    session(out).logout();
    return true;
  }

  /// Provides the session in a command, e.g. to determine the user: session(out).user()
  static tinyssh::SSHServerSession &session(Print &out) {
    return static_cast<tinyssh::SSHServerSession &>(out);
  }

 private:
  /// A network client with its session
  struct Connection {
    Connection(Client &client, tinytls::Drbg &rng, const tinytls::Ed25519 &key,
               tinyssh::SSHAuthenticator &authenticator, const char *prompt, int line_size)
        : net(client), session(rng, key, authenticator, prompt, line_size) {}
    Client net;
    tinyssh::SSHServerSession session;
  };

  struct User {
    char name[TINYSSH_MAX_USER_LENGTH + 1];
    uint8_t password[32];  ///< SHA-256 hash
  };

  struct Key {
    char name[TINYSSH_MAX_USER_LENGTH + 1];
    uint8_t key[32];
  };

  Server *p_server;
  tinytls::Entropy entropy;
  tinytls::Drbg rng;
  tinytls::Ed25519 host_key;
  Connection *connections[TINYSSH_MAX_SESSIONS] = {};
  User users[TINYSSH_MAX_USERS];
  int user_count = 0;
  Key keys[TINYSSH_MAX_AUTHORIZED_KEYS];
  int key_count = 0;
  PasswordCallback password_callback = nullptr;
  tinyssh::SSHSubsystem *subsystems = nullptr;
  const char *prompt = "> ";
  int no_connect_delay = 0;
  bool is_active = false;
  bool is_processing = false;
  bool is_ending = false;  ///< end() was called in a command or callback
  uint32_t last_accept = 0;
  char fingerprint[tinyssh::KeyFormat::FingerprintSize] = {0};

  bool seedRandom() {
    if (rng.seeded() || rng.seed(entropy)) return true;
    TINYSSH_LOGE("no random source: call addEntropySource()");
    return false;
  }

  void closeAll() {
    is_ending = false;
    for (auto &connection : connections) {
      if (connection == nullptr) continue;
      connection->session.disconnect();
      remove(connection);
    }
  }

  void remove(Connection *&connection) {
    tinyssh::deleteObject(connection);
    TINYSSH_LOGI("active clients: %d", count());
  }

  /// Accepts a new client
  void acceptClient() {
    // Asking for a new client is slow on some boards, so do not slow down existing ones
    if (count() > 0 && (int32_t)(millis() - last_accept) < TINYSSH_ACCEPT_INTERVAL_MS) return;
    last_accept = millis();
    Client client = p_server->accept();
    if (!client.connected()) {
      // The client can be gone already. Ethernet needs stop() to use its socket again. There, a
      // client with a socket is true even if it is not connected
      if (client) client.stop();
      return;
    }
    for (auto &connection : connections) {
      if (connection != nullptr) continue;
      client.setTimeout(TINYSSH_CLIENT_TIMEOUT_MS);
      tinyssh::NoDelay<Client>::apply(client);
      connection = tinyssh::createObject<Connection>(client, rng, host_key, authenticator(), prompt,
                                                      (int)max_input_buffer_size);
      if (connection == nullptr) break;
      connection->session.setSubsystems(subsystems);
      if (!connection->session.begin(connection->net)) {
        remove(connection);
        client.stop();
        return;
      }
      TINYSSH_LOGI("active clients: %d", count());
      return;
    }
    TINYSSH_LOGW("client refused: too many connections or not enough memory");
    client.stop();
  }

  tinyssh::SSHAuthenticator &authenticator() { return *this; }

  bool copyName(char *to, const char *name) const {
    size_t len = strlen(name);
    if (len == 0 || len > TINYSSH_MAX_USER_LENGTH) return false;
    memcpy(to, name, len + 1);
    return true;
  }

  void hashText(const char *text, uint8_t digest[32]) const {
    tinytls::Sha256 sha;
    sha.update((const uint8_t *)text, strlen(text));
    sha.finish(digest);
  }

  bool hasPasswords() const override { return user_count > 0 || password_callback != nullptr; }
  bool hasKeys() const override { return key_count > 0; }

  bool checkPassword(const char *user, const char *password) override {
    uint8_t digest[32];
    hashText(password, digest);
    bool known = false, ok = false;
    for (int j = 0; j < user_count; j++) {
      bool same_password = tinyssh::equalConstantTime(digest, users[j].password, 32);
      if (strcmp(user, users[j].name) != 0) continue;
      known = true;
      ok = ok || same_password;
    }
    if (known || password_callback == nullptr) return ok;
    return password_callback(user, password, this);
  }

  bool checkKey(const char *user, const uint8_t pub[32]) override {
    for (int j = 0; j < key_count; j++) {
      if (strcmp(user, keys[j].name) == 0 && memcmp(pub, keys[j].key, 32) == 0) return true;
    }
    return false;
  }
};
