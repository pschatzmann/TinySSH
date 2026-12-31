// TinySSHClient against TinySSHServer in memory.
#include "fixture.h"
#include "test_main.h"

using namespace tinyssh;

static std::string reference_text = "reference";

static bool cmdPing(tinyssh::Str &, tinyssh::Vector<tinyssh::Str> parameters, Print &out, tinyssh::CommandServer *self) {
  out.print("pong");
  for (auto &p : parameters) {
    out.print(" ");
    out.print(p.c_str());
  }
  if (self->getReference() != nullptr) out.print(((std::string *)self->getReference())->c_str());
  return true;
}
static bool cmdFail(tinyssh::Str &, tinyssh::Vector<tinyssh::Str>, Print &, tinyssh::CommandServer *) { return false; }
static bool cmdUser(tinyssh::Str &, tinyssh::Vector<tinyssh::Str>, Print &out, tinyssh::CommandServer *) {
  out.print(static_cast<SSHServerSession &>(out).user());
  return true;
}
// Prints the number of bytes given by the parameter
static bool cmdBig(tinyssh::Str &, tinyssh::Vector<tinyssh::Str> parameters, Print &out, tinyssh::CommandServer *) {
  int n = atoi(parameters[0].c_str());
  for (int i = 0; i < n; i++) {
    if (out.write((uint8_t)('a' + i % 26)) != 1) return false;
  }
  return true;
}

struct CommandFixture : Fixture {
  CommandFixture() {
    server.addCommand("ping", cmdPing, "(text)");
    server.addCommand("fail", cmdFail);
    server.addCommand("user", cmdUser);
    server.addCommand("big", cmdBig);
  }
};

TEST(loopback_execute) {
  CommandFixture f;
  f.server.setReference(&reference_text);
  CHECK(f.server.begin());
  CHECK(f.connect());
  CHECK(f.client.loggedIn());
  CHECK(f.server.count() == 1 && f.server.countActive() == 1);
  CHECK(f.run("ping a 'b c'") == "pong a b creference");
  CHECK(f.status == 0);
  CHECK(f.run("ping(x,y)") == "pong x yreference" && f.status == 0);
  CHECK(f.run("fail").empty() && f.status == 1);
  CHECK(f.run("unknown").find("Invalid command: 'unknown'") != std::string::npos && f.status == 1);
  CHECK(f.run("help").find("ping") != std::string::npos);
  CHECK(f.run("user") == "admin");
  CHECK(f.run("bye") == "Bye\r\n" && f.status == 0);
  CHECK(f.client.loggedIn());
  f.client.stop();
  CHECK(!f.client.loggedIn() && !f.client.connected());
  f.server.processCommand();
  CHECK(f.server.count() == 0);
  CHECK(f.connect());  // the client can be used again
}

TEST(loopback_needs_login) {
  CommandFixture f;
  MemoryServer net;
  TinySSHServer<MemoryServer, MemoryClient> open_server(net);
  CHECK(!open_server.begin());
  CHECK(!open_server.addUser("admin", ""));
  CHECK(!open_server.addUser("", "x"));
  CHECK(!open_server.addUser("0123456789012345678901234567890123456789", "x"));
  CHECK(f.server.begin());
  CHECK(!f.connect("admin", "wrong"));
  CHECK(f.client.lastError() == SSHError::AuthenticationFailed);
  CHECK(!f.connect("other", "secret"));
  CHECK(!f.connect("admin", nullptr));
  CHECK(!f.connect("admin", "secret2"));
  CHECK(f.server.countActive() == 0);
  CHECK(!f.client.execute("ping"));
}

static bool checkPassword(const char *user, const char *password, tinyssh::CommandServer *) {
  return strcmp(user, "guest") == 0 && strcmp(password, "welcome") == 0;
}

TEST(loopback_password_callback) {
  CommandFixture f;
  f.server.setPasswordCallback(checkPassword);
  CHECK(f.server.begin());
  CHECK(f.connect("guest", "welcome") && f.run("user") == "guest");
  CHECK(!f.connect("guest", "secret"));
  CHECK(f.connect("admin", "secret"));
}

TEST(loopback_public_key) {
  CommandFixture f;
  uint8_t seed[32];
  CHECK(f.client.createPrivateKey(seed));
  CHECK(!f.server.addAuthorizedKey("admin", "ssh-rsa AAAA"));
  CHECK(f.server.addAuthorizedKey("robot", f.client.publicKey()));
  CHECK(f.server.begin());
  CHECK(f.connect("robot", nullptr) && f.run("user") == "robot");
  CHECK(!f.connect("admin", nullptr));           // key of another user
  CHECK(f.connect("admin", "secret"));           // falls back to the password
  CHECK(f.client.createPrivateKey(seed));
  CHECK(!f.connect("robot", nullptr));           // unknown key
}

static std::string seen_fingerprint;
static bool acceptKey(const char *fingerprint) {
  seen_fingerprint = fingerprint;
  return true;
}

TEST(loopback_host_key) {
  CommandFixture f;
  uint8_t seed[32], pub[32];
  CHECK(f.server.createHostKey(seed));
  CHECK(f.server.begin());
  std::string print = f.server.hostKeyFingerprint();
  f.client.setHostKeyCallback(nullptr);  // the default: nothing is trusted
  CHECK(!f.connect());
  CHECK(f.client.lastError() == SSHError::HostKeyRejected);
  CHECK(print == f.client.hostKeyFingerprint());
  CHECK(f.client.setHostKey(print.c_str()) && f.connect());
  std::string wrong = print;
  wrong[10] = wrong[10] == 'A' ? 'B' : 'A';
  CHECK(f.client.setHostKey(wrong.c_str()) && !f.connect());
  CHECK(!f.client.setHostKey("SHA256:abc") && !f.connect());
  tinytls::Ed25519 key;
  key.setKey(seed);
  key.publicKey(pub);
  char text[KeyFormat::PublicTextSize];
  KeyFormat::toText(pub, text);
  CHECK(f.client.setHostKey(text) && f.connect());
  f.client.setHostKeyCallback(acceptKey);
  CHECK(f.connect() && seen_fingerprint == print);
}

TEST(loopback_shell) {
  CommandFixture f;
  CHECK(f.server.begin() && f.connect());
  CHECK(f.client.shell());
  CHECK(f.expect("Welcome"));
  CHECK(f.expect("> "));
  f.client.print("pinx\bg\x1b[A 1\r");  // with backspace and cursor key
  CHECK(f.expect("pong 1"));
  f.client.print("garbage\x03");
  CHECK(f.expect("^C"));
  f.client.print("bye\r");
  CHECK(f.expect("Bye"));
  uint32_t start = millis();
  while (f.client.connected() && millis() - start < 2000) f.client.read();
  CHECK(!f.client.connected() && f.client.loggedIn());
  CHECK(f.client.exitStatus() == 0);

  CHECK(f.client.shell(false));  // without terminal: no echo and prompt
  f.client.print("ping 2\nping 3");
  f.client.sendEof();
  std::string text;
  while (f.client.connected()) {
    int c = f.client.read();
    if (c >= 0) text += (char)c;
  }
  CHECK(text == "pong 2pong 3");
}

TEST(flow_control_and_rekey) {
  CommandFixture f;  // TINYSSH_REKEY_BYTES is small in this program
  f.max_write = 100;
  CHECK(f.server.begin());
  f.startThread();
  CHECK(f.connect());
  std::string text = f.run("big 300000");
  CHECK(text.size() == 300000 && f.status == 0);
  bool same = true;
  for (size_t i = 0; i < text.size(); i++) same = same && text[i] == (char)('a' + i % 26);
  CHECK(same);
  // The other direction: 100000 bytes in many lines
  CHECK(f.client.shell(false));
  size_t n = 0;
  for (int i = 0; i < 10000; i++) {
    CHECK(f.client.print("ping      \n") > 0);
    // the output must be read too: the server stops if it cannot send
    while (f.client.available() > 0 && f.client.read() >= 0) n++;
  }
  f.client.sendEof();
  while (f.client.connected()) {
    if (f.client.read() >= 0) n++;
  }
  CHECK(n == 40000);
  CHECK(f.client.loggedIn());
}

TEST(loopback_modified_packet) {
  CommandFixture f;
  int packets = 0;
  bool modify = false;
  f.filter = [&](int side, std::string &data) {
    if (modify && side == 1 && packets++ == 0) data[data.size() / 2] ^= 1;
  };
  CHECK(f.server.begin() && f.connect());
  modify = true;
  f.run("ping");
  CHECK(f.status == -1);
  CHECK(f.client.lastError() == SSHError::MacError);
}

TEST(loopback_inserted_packet) {
  // Terrapin: a message inserted before the encryption starts must end the connection
  CommandFixture f;
  int writes = 0;
  f.filter = [&](int side, std::string &data) {
    if (side != 1 || ++writes != 2) return;  // the version line is the first one
    static const uint8_t ignore[] = {0, 0, 0, 12, 6, MsgIgnore, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0};
    data += std::string((const char *)ignore, sizeof(ignore));
  };
  CHECK(f.server.begin() && !f.connect());
  CHECK(f.client.lastError() == SSHError::ProtocolError);
}

TEST(loopback_too_many_clients) {
  CommandFixture f;
  CHECK(f.server.begin());
  std::vector<std::unique_ptr<MemoryClient>> nets;
  std::vector<std::unique_ptr<TinySSHClient>> clients;
  for (int i = 0; i < TINYSSH_MAX_SESSIONS + 1; i++) {
    nets.emplace_back(new MemoryClient());
    nets.back()->on_connect = f.net_client.on_connect;
    nets.back()->idle = f.net_client.idle;
    clients.emplace_back(new TinySSHClient(*nets.back()));
    clients.back()->setInsecure();
    CHECK(clients.back()->connect("memory", 22, "admin", "secret") == (i < TINYSSH_MAX_SESSIONS));
  }
  CHECK(f.server.countActive() == TINYSSH_MAX_SESSIONS);
  StringPrint a, b;
  CHECK(clients[0]->execute("ping 1", a) == 0 && clients[1]->execute("ping 2", b) == 0);
  CHECK(a.text == "pong 1" && b.text == "pong 2");
  f.server.end();
  CHECK(f.server.count() == 0);
}

static bool cmdStop(tinyssh::Str &, tinyssh::Vector<tinyssh::Str>, Print &out, tinyssh::CommandServer *self) {
  self->end();
  out.print("stopped");
  return true;
}
static bool stopInCallback(const char *, const char *, tinyssh::CommandServer *self) {
  self->end();
  return true;
}

TEST(loopback_end_in_command) {
  CommandFixture f;
  f.server.addCommand("stop", cmdStop);
  CHECK(f.server.begin() && f.connect());
  CHECK(f.client.execute("stop"));
  CHECK(f.expect("stopped"));
  CHECK(f.server.count() == 0);
  CHECK(f.server.begin() && f.connect() && f.run("ping") == "pong");

  CommandFixture g;
  g.server.setPasswordCallback(stopInCallback);
  CHECK(g.server.begin());
  g.connect("guest", "x");
  CHECK(g.server.count() == 0);
}

TEST(loopback_closed_before_accept) {
  CommandFixture f;
  CHECK(f.server.begin());
  auto link = std::make_shared<MemoryLink>();
  link->open = false;  // the client has gone already
  f.net_server.add(link);
  f.server.processCommand();
  CHECK(link->stopped[1]);
  CHECK(f.server.count() == 0);
}

static std::atomic<bool> hold_active, hold_release;
static std::string hold_parameter;
// Reads input until it is released
static bool cmdHold(tinyssh::Str &, tinyssh::Vector<tinyssh::Str> parameters, Print &out, tinyssh::CommandServer *) {
  hold_active = true;
  while (!hold_release) static_cast<SSHServerSession &>(out).available();
  hold_parameter = parameters[0].c_str();
  hold_active = false;
  return false;
}

TEST(loopback_channel_during_command) {
  CommandFixture f;
  f.server.addCommand("hold", cmdHold);
  CHECK(f.server.begin());
  hold_active = hold_release = false;
  f.startThread();
  CHECK(f.connect());
  CHECK(f.client.execute("hold first"));
  uint32_t start = millis();
  while (!hold_active && millis() - start < 2000) delay(1);
  CHECK(hold_active);
  // This closes the channel of the first command, which is still running
  CHECK(!f.client.execute("ping second"));
  CHECK(f.client.lastError() == SSHError::ChannelFailed);
  hold_release = true;
  start = millis();
  while (hold_active && millis() - start < 2000) delay(1);
  CHECK(hold_parameter == "first");
  delay(20);
  CHECK(f.run("ping third") == "pong third" && f.status == 0);
}

TEST(loopback_long_line) {
  CommandFixture f;
  CHECK(f.server.begin() && f.connect() && f.client.shell(false));
  std::string line = "ping " + std::string(300, 'x');
  f.client.print((line + "\nping 2\n" + line).c_str());
  f.client.sendEof();
  std::string text;
  while (f.client.connected()) {
    int c = f.client.read();
    if (c >= 0) text += (char)c;
  }
  CHECK(text == "Error: the line is too long\r\npong 2Error: the line is too long\r\n");
}

TEST(loopback_long_command) {
  CommandFixture f;
  f.server.setMaxInputBufferSize(4000);
  CHECK(f.server.begin() && f.connect());
  const size_t longest = TINYSSH_MAX_DATA_SIZE - 9;
  std::string text(longest - 5, 'x');
  CHECK(f.run(("ping " + text).c_str()) == "pong " + text);
  CHECK(f.run(("ping " + text + "x").c_str()).empty() && f.status == -1);
  CHECK(f.client.lastError() == SSHError::CommandTooLong);
  CHECK(f.client.loggedIn());
  CHECK(f.run("ping 1") == "pong 1");
}

TEST(flow_start_and_rekey) {
  CommandFixture f;
  f.server.setMaxInputBufferSize(1100);
  CHECK(f.server.begin());
  f.startThread();  // the output of a command waits for the end of a key exchange
  CHECK(f.connect());
  // Some of the many key exchanges begin when the channel is opened, so just before the command
  // is sent. It must be longer than the buffer for messages during a key exchange
  for (int i = 0; i < 500; i++) {
    std::string text(300 + i % 61, 'x');  // different sizes, so that the moment varies
    if (f.run(("ping " + text).c_str()) == "pong " + text && f.status == 0) continue;
    fprintf(stderr, "  command %d: %s\n", i, f.client.errorText());
    CHECK(false);
    break;
  }
}
