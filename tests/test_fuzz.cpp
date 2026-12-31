// Hostile peers: random and modified data before and after the encryption starts. The tests
// are most useful with the address and undefined behaviour sanitizers.
#include <Arduino.h>
#include <random>
#include "TinySSH.h"
#include "memory_net.h"
#include "test_main.h"

using namespace tinyssh;

typedef TinySSHServer<MemoryServer, MemoryClient> TestServer;

static bool cmdEcho(tinyssh::Str &, tinyssh::Vector<tinyssh::Str> parameters, Print &out, tinyssh::CommandServer *) {
  for (auto &p : parameters) out.println(p.c_str());
  return true;
}

/// Client which sends arbitrary messages
class HostileClient : public SSHTransport {
 public:
  HostileClient(tinytls::Drbg &rng) : SSHTransport(Role::Client, rng) {}
  void message(const std::string &m) {
    if (m.empty() || m.size() > MaxPayload) return;
    begin((uint8_t)m[0]).raw((const uint8_t *)m.data() + 1, m.size() - 1);
    send();
  }
  int successes = 0;

 protected:
  bool onHostKey(const uint8_t[32]) override { return true; }
  bool onMessage(uint8_t type, PacketReader &) override {
    if (type == MsgUserauthSuccess) successes++;
    return true;
  }
};

static std::string build(std::function<void(PacketWriter &)> fn) {
  uint8_t data[1024];
  PacketWriter w(data, sizeof(data));
  fn(w);
  return std::string((char *)data, w.length());
}

static std::vector<std::string> messages(uint32_t channel) {
  std::vector<std::string> m;
  m.push_back(build([](PacketWriter &w) { w.u8(MsgServiceRequest).string("ssh-userauth"); }));
  m.push_back(build([](PacketWriter &w) {
    w.u8(MsgUserauthRequest).string("admin").string("ssh-connection").string("password").boolean(false).string("wrong");
  }));
  m.push_back(build([](PacketWriter &w) {
    const uint8_t pub[32] = {0};
    uint8_t blob[51], sig[83] = {0};
    KeyFormat::toBlob(pub, blob);
    w.u8(MsgUserauthRequest).string("admin").string("ssh-connection").string("publickey").boolean(true);
    w.string("ssh-ed25519").string(blob, 51).string(sig, 83);
  }));
  m.push_back(build([](PacketWriter &w) { w.u8(MsgGlobalRequest).string("tcpip-forward").boolean(true); }));
  m.push_back(build([](PacketWriter &w) { w.u8(MsgChannelOpen).string("session").u32(7).u32(5000).u32(500); }));
  auto request = [&](const char *name) {
    return build([&](PacketWriter &w) { w.u8(MsgChannelRequest).u32(channel).string(name).boolean(true).string("echo a b c"); });
  };
  m.push_back(request("pty-req"));
  m.push_back(request("shell"));
  m.push_back(request("exec"));
  m.push_back(build([&](PacketWriter &w) { w.u8(MsgChannelData).u32(channel).string("echo(1,'2'\")\r\x1b[A\x7f"); }));
  m.push_back(build([&](PacketWriter &w) { w.u8(MsgChannelWindowAdjust).u32(channel).u32(1000); }));
  m.push_back(build([&](PacketWriter &w) { w.u8(MsgChannelEof).u32(channel); }));
  m.push_back(build([&](PacketWriter &w) { w.u8(MsgChannelClose).u32(channel); }));
  return m;
}

static void mutate(std::string &m, std::mt19937 &random) {
  int n = 1 + random() % 3;
  for (int i = 0; i < n && !m.empty(); i++) {
    size_t pos = random() % m.size();
    switch (random() % 5) {
      case 0: m[pos] ^= (char)(1 << random() % 8); break;
      case 1: m[pos] = (char)random(); break;
      case 2: m.resize(pos); break;
      case 3: m.insert(pos, random() % 40, (char)random()); break;
      case 4: m[pos] = (char)0xFF; break;
    }
  }
}

struct FuzzServer {
  FuzzServer() : server(net) {
    server.addUser("admin", "secret");
    server.addAuthorizedKey("admin", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
    server.addCommand("echo", cmdEcho);
    server.begin();
    tinytls::Entropy entropy;
    rng.seed(entropy);
  }
  std::shared_ptr<MemoryLink> open(MemoryClient &c) {
    server.end();
    server.begin();
    auto link = std::make_shared<MemoryLink>();
    net.add(link);
    c.setLink(link, 0);
    return link;
  }
  MemoryServer net;
  TestServer server;
  tinytls::Drbg rng;
};

static void run_fuzz_before_encryption(int seed, int rounds) {
  FuzzServer f;
  std::mt19937 random((unsigned)seed);
  for (int round = 0; round < rounds; round++) {
    MemoryClient net;
    auto link = f.open(net);
    // the start of a valid client, with modifications
    HostileClient hostile(f.rng);
    int part = 0, target = random() % 4;
    link->filter = [&](int side, std::string &data) {
      if (side == 0 && part++ == target) mutate(data, random);
    };
    hostile.start(net);
    for (int i = 0; i < 6; i++) {
      f.server.processCommand();
      hostile.poll();
    }
    CHECK(f.server.countActive() == 0);
  }
}
TEST(fuzz_before_encryption_1) { run_fuzz_before_encryption(100, 500); }
TEST(fuzz_before_encryption_2) { run_fuzz_before_encryption(101, 500); }
TEST(fuzz_before_encryption_3) { run_fuzz_before_encryption(102, 500); }

TEST(fuzz_no_access_without_login) {
  FuzzServer f;
  std::mt19937 random(2);
  for (int round = 0; round < 150; round++) {
    MemoryClient net;
    f.open(net);
    HostileClient hostile(f.rng);
    hostile.start(net);
    for (int i = 0; i < 6 && !hostile.encrypted(); i++) {
      f.server.processCommand();
      hostile.poll();
    }
    CHECK(hostile.encrypted());
    auto list = messages(0);
    for (int i = 0; i < 30 && hostile.alive(); i++) {
      std::string m = i == 0 ? list[0] : list[random() % list.size()];
      if (i > 0 && random() % 2) mutate(m, random);
      hostile.message(m);
      f.server.processCommand();
      hostile.poll();
      CHECK(f.server.countActive() == 0 && hostile.successes == 0);
    }
  }
}

static void run_fuzz_after_login(int seed, int rounds) {
  FuzzServer f;
  std::mt19937 random((unsigned)seed);
  for (int round = 0; round < rounds; round++) {
    MemoryClient net;
    f.open(net);
    HostileClient hostile(f.rng);
    hostile.start(net);
    for (int i = 0; i < 6 && !hostile.encrypted(); i++) {
      f.server.processCommand();
      hostile.poll();
    }
    hostile.message(messages(0)[0]);
    hostile.message(build([](PacketWriter &w) {
      w.u8(MsgUserauthRequest).string("admin").string("ssh-connection").string("password").boolean(false).string("secret");
    }));
    f.server.processCommand();
    hostile.poll();
    CHECK(f.server.countActive() == 1);
    uint32_t channel = 0;
    for (int i = 0; i < 40 && hostile.alive(); i++) {
      auto list = messages(channel);
      std::string m = i == 0 ? list[4] : list[random() % list.size()];
      if (i > 0 && random() % 4 == 0) mutate(m, random);
      if (!m.empty() && m[0] == MsgChannelClose) channel++;
      hostile.message(m);
      f.server.processCommand();
      hostile.poll();
    }
  }
}
TEST(fuzz_after_login_1) { run_fuzz_after_login(300, 200); }
TEST(fuzz_after_login_2) { run_fuzz_after_login(301, 200); }

static void run_fuzz_hostile_server(int seed, int rounds) {
  // The client gets modified data from the server
  std::mt19937 random((unsigned)seed);
  FuzzServer f;
  for (int round = 0; round < rounds; round++) {
    MemoryClient net;
    net.on_connect = [&](MemoryClient &c) {
      auto link = f.open(c);
      int target = random() % 4;
      auto part = std::make_shared<int>(0);
      link->filter = [&random, target, part](int side, std::string &data) {
        if (side == 1 && (*part)++ == target) mutate(data, random);
      };
      return 1;
    };
    int idle = 0;
    net.idle = [&]() {
      f.server.processCommand();
      if (++idle > 20) net.stop();
    };
    TinySSHClient client(net);
    client.setInsecure();
    client.connect("memory", 22, "admin", "wrong");
    CHECK(!client.loggedIn());
  }
}
TEST(fuzz_hostile_server_1) { run_fuzz_hostile_server(400, 400); }
TEST(fuzz_hostile_server_2) { run_fuzz_hostile_server(401, 400); }
