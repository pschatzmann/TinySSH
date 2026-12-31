// TinySFTPServer with TinySFTPClient, both in memory.
#include <map>
#include <random>
#include "fixture.h"
#include "test_fs.h"
#include "test_main.h"
// after the file system, like in a sketch
#include "TinySFTPClient.h"
#include "TinySFTPServer.h"

using namespace tinyssh;

class Text : public Stream {
 public:
  Text(const std::string &t = "") : text(t) {}
  size_t write(uint8_t c) override {
    text += (char)c;
    return 1;
  }
  int available() override { return (int)(text.size() - pos); }
  int read() override { return pos < text.size() ? (uint8_t)text[pos++] : -1; }
  int peek() override { return pos < text.size() ? (uint8_t)text[pos] : -1; }
  void flush() override {}
  std::string text;
  size_t pos = 0;
};

static std::mt19937 generator(1);
static std::string randomText(size_t len) {
  std::string s(len, 0);
  for (char &c : s) c = (char)generator();
  return s;
}

template <class FS>
struct SFTPFixture : Fixture {
  SFTPFixture(const char *root = "/") : sftp_server(fs, root), sftp(client) {
    CHECK(server.addSubsystem("sftp", sftp_server) && !server.addSubsystem("sftp", sftp_server));
    CHECK(server.begin() && connect());
  }
  std::string download(const char *path) {
    Text t;
    return sftp.get(path, t) ? t.text : "failed";
  }
  bool upload(const char *path, const std::string &content) {
    Text t(content);
    return sftp.put(t, path);
  }
  FS fs;
  TinySFTPServer sftp_server;
  TinySFTPClient sftp;
};

template <class FS>
static void testFiles(bool can_rename) {
  SFTPFixture<FS> f;
  CHECK(f.sftp.begin());
  for (size_t size : {0, 1, 1010, 1011, 1012, 1024, 1025, 32768, 32769, 300000}) {
    std::string text = randomText(size);
    CHECK(f.upload("data", text) && f.download("/data") == text);
    SFTPInfo info;
    CHECK(f.sftp.info("data", info) && info.size == size && !info.is_directory);
  }
  // Changes in an existing file, and random access
  std::string text = randomText(20000);
  CHECK(f.upload("data", text));
  {
    SFTPFile a = f.sftp.open("data", SFTPMode::Append);
    CHECK(a.print("end") == 3);
    a.flush();
    CHECK(a.print("more") == 4 && a.close());
    text += "endmore";
    SFTPFile r = f.sftp.open("data");
    for (int i = 0; i < 50; i++) {
      size_t pos = generator() % text.size();
      CHECK(r.seek(pos) && r.read() == (uint8_t)text[pos]);
    }
    SFTPFile w = f.sftp.open("new", SFTPMode::Write);
    CHECK(w.print("0123456789") == 10 && w.seek(3) && w.print("abc") == 3 && w.close());
    CHECK(f.download("new") == "012abc6789" && f.download("data") == text);
  }
  // Directories
  CHECK(f.sftp.mkdir("dir") && !f.sftp.mkdir("dir") && f.sftp.mkdir("dir/sub"));
  std::string long_name(250, 'n');
  for (int i = 0; i < 40; i++) CHECK(f.upload(("dir/" + std::to_string(i)).c_str(), std::string(i, 'x')));
  CHECK(f.upload(("dir/" + long_name.substr(0, 200)).c_str(), "x"));
  std::map<std::string, SFTPInfo> found;
  CHECK(f.sftp.list("dir", [&](const SFTPInfo &info) { found[info.name] = info; }));
  CHECK(found.size() == 42 && found["sub"].is_directory && found["33"].size == 33 && !found["33"].is_directory);
  CHECK(found["sub"].modified == 0 && (found["33"].modified != 0) == can_rename);
  CHECK(f.sftp.list("dir/sub", [&](const SFTPInfo &) { CHECK(false); }));
  CHECK(!f.sftp.rmdir("dir") && f.sftp.rmdir("dir/sub") && !f.sftp.exists("dir/sub"));
  CHECK(!f.sftp.remove("dir") && f.sftp.remove("dir/1") && !f.sftp.remove("dir/1"));
  CHECK(f.sftp.lastStatus() == SFTPStatus::NoSuchFile);
  CHECK(!f.sftp.rename("data", "new") && f.sftp.lastStatus() == SFTPStatus::Failure);
  CHECK(f.sftp.rename("data", "dir/moved") == can_rename);
  CHECK(can_rename ? f.download("dir/moved") == text : f.sftp.lastStatus() == SFTPStatus::Unsupported);
  CHECK(!f.sftp.rmdir("/") && !f.sftp.rename("/", "x"));
  // The disk is full
  f.fs.limit = 5000;
  CHECK(!f.upload("full", text) && f.sftp.lastStatus() == SFTPStatus::Failure);
  f.fs.limit = SIZE_MAX;
  CHECK(f.sftp.exists("new"));
  // All files are closed when the channel ends
  SFTPFile open1 = f.sftp.open("new"), open2 = f.sftp.open("dir/3");
  CHECK(HostFile::count() == 2);
  StringPrint out;
  CHECK(f.client.execute("help", out) == 0 && !out.text.empty());
  CHECK(HostFile::count() == 0);
}
TEST(server_files_text_mode) { testFiles<TextModeFS>(true); }
TEST(server_files_numeric_mode) { testFiles<NumericModeFS>(false); }

TEST(server_files_root) {
  SFTPFixture<TextModeFS> f("/public/");
  f.fs.mkdir("/public");
  CHECK(f.fs.open("/secret", "w").print("secret") == 6);
  CHECK(f.sftp.begin() && f.upload("a", "text") && f.fs.exists("/public/a"));
  CHECK(f.download("/x/../a") == "text" && f.download("//./a") == "text" && f.download("../../../a") == "text");
  for (const char *path : {"../secret", "/../secret", "x/../../secret", "..\\secret", "/public/../../secret", "secret"}) {
    CHECK(!f.sftp.exists(path) && f.sftp.lastStatus() == SFTPStatus::NoSuchFile);
    CHECK(!f.sftp.remove(path));
  }
  CHECK(!f.sftp.rename("a", "..\\b") && f.sftp.rename("a", "../../b") && f.fs.exists("/public/b"));
  CHECK(!f.sftp.exists(std::string(300, 'x').c_str()) && !f.sftp.exists(std::string(3000, 'x').c_str()));
  CHECK(f.sftp.exists("b"));
  CHECK(!f.sftp.rmdir("/") && f.fs.exists("/public") && f.fs.exists("/secret"));
}

TEST(server_files_read_only) {
  SFTPFixture<TextModeFS> f;
  CHECK(f.sftp.begin() && f.upload("a", "text") && f.sftp.mkdir("d"));
  f.sftp_server.setReadOnly(true);
  CHECK(f.sftp.begin() && f.download("a") == "text");
  CHECK(!f.upload("a", "new") && f.sftp.lastStatus() == SFTPStatus::PermissionDenied);
  CHECK(!f.sftp.open("b", SFTPMode::Append) && !f.sftp.remove("a") && !f.sftp.rename("a", "b"));
  CHECK(!f.sftp.mkdir("e") && !f.sftp.rmdir("d") && f.sftp.lastStatus() == SFTPStatus::PermissionDenied);
  CHECK(f.download("a") == "text" && f.fs.exists("/d"));
}

TEST(server_files_limits) {
  SFTPFixture<TextModeFS> f;
  CHECK(!f.client.subsystem("other") && f.sftp.begin() && f.upload("a", "text"));
  SFTPFile files[TINYSFTP_MAX_FILES + 1];
  for (int i = 0; i <= TINYSFTP_MAX_FILES; i++) {
    files[i] = f.sftp.open("a");
    CHECK((bool)files[i] == (i < TINYSFTP_MAX_FILES));
  }
  CHECK(files[0].close() && f.sftp.open("a"));
}

static bool cmdPing(Str &, Vector<Str>, Print &out, CommandServer *) {
  out.print("pong");
  return true;
}

// A transfer must not block the other connection
TEST(server_files_two_clients) {
  SFTPFixture<TextModeFS> f;
  f.server.addCommand("ping", cmdPing);
  std::string text = randomText(200000);
  CHECK(f.sftp.begin() && f.upload("a", text));
  MemoryClient net;
  net.on_connect = f.net_client.on_connect;
  net.idle = f.net_client.idle;
  TinySSHClient other(net);
  other.setInsecure();
  CHECK(other.connect("memory", 22, "admin", "secret"));
  SFTPFile file = f.sftp.open("a");
  std::string got;
  uint8_t block[5000];
  int n, pings = 0;
  while ((n = file.read(block, sizeof(block))) > 0) {
    got.append((char *)block, n);
    StringPrint out;
    if (other.execute("ping", out) == 0 && out.text == "pong") pings++;
  }
  CHECK(got == text && pings == 40);
}

// Modified requests: the server must stay usable, and nothing may happen outside of its root
static void fuzz(unsigned seed, int count) {
  SFTPFixture<TextModeFS> f("/public");
  f.fs.mkdir("/public");
  f.fs.open("/secret", "w").print("secret");
  std::mt19937 random(seed);
  auto u32 = [](uint32_t v) {
    return std::string({(char)(v >> 24), (char)(v >> 16), (char)(v >> 8), (char)v});
  };
  auto str = [&](const std::string &s) { return u32((uint32_t)s.size()) + s; };
  int ended = 0;
  for (int i = 0; i < count; i++) {
    CHECK(f.client.subsystem("sftp"));
    std::string data = u32(5) + "\1" + u32(3);
    const char *names[] = {"a", "b", "/", "d", "d/x", "../secret", ".", "..", "/a/b/c", ""};
    uint32_t handle = 0;
    for (int j = random() % 30; j >= 0; j--) {
      int type = 3 + random() % 17;
      std::string body = u32(j);
      std::string name = str(names[random() % 10]), h = str(u32(handle > 0 ? random() % handle + 1 : 0));
      switch (type) {
        case 3: body += name + u32(random() % 64) + u32(0); handle++; break;
        case 4: case 8: case 12: body += h; break;
        case 5: body += h + u32(0) + u32(random() % 3000) + u32(random() % 5000); break;
        case 6: body += h + u32(0) + u32(random() % 3000) + str(std::string(random() % 3000, 'w')); break;
        case 9: body += name + u32(1) + u32(0) + u32(random() % 2); break;
        case 10: body += h + u32(4) + u32(0644); break;
        case 11: body += name; handle++; break;
        case 18: body += name + str(names[random() % 10]); break;
        default: body += name + u32(0);
      }
      data += u32((uint32_t)body.size() + 1) + (char)type + body;
    }
    for (int j = random() % 4; j > 0; j--) {
      size_t pos = random() % data.size();
      switch (random() % 4) {
        case 0: data[pos] ^= 1 << random() % 8; break;
        case 1: data[pos] = (char)0xFF; break;
        case 2: data.erase(pos, random() % 5 + 1); break;
        default: data.insert(pos, std::string(random() % 5 + 1, (char)random()));
      }
      if (data.empty()) data = "x";
    }
    for (size_t pos = 0; pos < data.size() && f.client.connected();) {
      size_t n = std::min<size_t>(random() % 700 + 1, data.size() - pos);
      f.client.write((const uint8_t *)data.data() + pos, n);
      pos += n;
      while (f.client.available() > 0) f.client.read();
    }
    if (!f.client.connected()) ended++;
    f.client.sendEof();
    uint32_t start = millis();
    while (f.client.connected() && millis() - start < 5000) f.client.read();
    CHECK(!f.client.connected() && f.client.loggedIn());
  }
  CHECK(ended > 0 && ended < count);
  CHECK(f.sftp.begin() && f.upload("test", "text") && f.download("test") == "text");
  uint8_t secret[10];
  CHECK(f.fs.open("/secret").read(secret, 10) == 6 && memcmp(secret, "secret", 6) == 0);
  int outside = 0;
  HostFile root = f.fs.open("/");
  while (HostFile e = root.openNextFile()) outside++;
  CHECK(outside == 2);
}
TEST(server_fuzz_1) { fuzz(1, 1500); }
TEST(server_fuzz_2) { fuzz(2, 1500); }
