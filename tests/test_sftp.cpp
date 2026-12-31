// TinySFTPClient with the SFTP server of OpenSSH, which works in a temporary directory.
#include <dirent.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>
#include <functional>
#include <map>
#include <random>
#include "TinySFTPClient.h"
#include "test_main.h"

// Starts the server and exchanges data with it
class ServerClient : public Client {
 public:
  ~ServerClient() { stop(); }
  int connect(IPAddress, uint16_t) override { return 0; }
  int connect(const char *, uint16_t) override { return 0; }
  bool start(const char *directory) {
    stop();
    int fd[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, fd) != 0) return false;
    pid_ = fork();
    if (pid_ == 0) {
      dup2(fd[1], 0);
      dup2(fd[1], 1);
      int null = open("/dev/null", O_WRONLY);
      dup2(null, 2);
      close(fd[0]);
      close(fd[1]);
      if (chdir(directory) != 0) _exit(1);
      execl(SFTP_SERVER, SFTP_SERVER, (char *)nullptr);
      _exit(1);
    }
    close(fd[1]);
    fd_ = fd[0];
    return pid_ > 0;
  }
  size_t write(uint8_t c) override { return write(&c, 1); }
  size_t write(const uint8_t *data, size_t len) override {
    ssize_t n = fd_ < 0 ? -1 : send(fd_, data, len, MSG_NOSIGNAL);
    return n < 0 ? 0 : (size_t)n;
  }
  int available() override {
    if (fd_ < 0) return 0;
    if (pos_ == in_.size()) {
      struct pollfd p = {fd_, POLLIN, 0};
      if (::poll(&p, 1, 1) <= 0) return 0;
      char block[2000];
      ssize_t n = recv(fd_, block, sizeof(block), 0);
      if (n <= 0) {
        ended_ = true;
        return 0;
      }
      in_.assign(block, (size_t)n);
      pos_ = 0;
      if (filter) filter(in_);
    }
    return (int)(in_.size() - pos_);
  }
  int read() override {
    uint8_t c;
    return read(&c, 1) == 1 ? c : -1;
  }
  int read(uint8_t *data, size_t len) override {
    size_t n = in_.size() - pos_;
    if (n == 0) return -1;
    if (n > len) n = len;
    memcpy(data, in_.data() + pos_, n);
    pos_ += n;
    return (int)n;
  }
  int peek() override { return pos_ < in_.size() ? (uint8_t)in_[pos_] : -1; }
  void flush() override {}
  void stop() override {
    if (fd_ >= 0) close(fd_);
    fd_ = -1;
    if (pid_ > 0) {
      kill(pid_, SIGTERM);
      waitpid(pid_, nullptr, 0);
    }
    pid_ = 0;
    in_.clear();
    pos_ = 0;
    ended_ = false;
  }
  uint8_t connected() override { return fd_ >= 0 && (!ended_ || pos_ < in_.size()); }
  operator bool() override { return connected(); }

  std::function<void(std::string &)> filter;

 private:
  int fd_ = -1;
  pid_t pid_ = 0;
  std::string in_;
  size_t pos_ = 0;
  bool ended_ = false;
};

struct Directory {
  Directory() {
    char name[] = "/tmp/tinysftp-XXXXXX";
    path = mkdtemp(name);
  }
  ~Directory() { removeAll(path); }
  static void removeAll(const std::string &path) {
    DIR *dir = opendir(path.c_str());
    while (dirent *e = readdir(dir)) {
      std::string name = e->d_name, full = path + "/" + name;
      if (name == "." || name == "..") continue;
      if (e->d_type == DT_DIR) {
        removeAll(full);
      } else {
        unlink(full.c_str());
      }
    }
    closedir(dir);
    rmdir(path.c_str());
  }
  std::string path;
};

class TestSFTP : public TinySFTPClient {
 public:
  TestSFTP() : TinySFTPClient(server) {}
  ~TestSFTP() { end(); }
  Directory dir;
  ServerClient server;

 protected:
  bool openChannel() override { return server.start(dir.path.c_str()); }
  void closeChannel() override { server.stop(); }
};

class Text : public Stream {
 public:
  Text(const std::string &t = "") : text(t) {}
  size_t write(uint8_t c) override {
    if (text.size() >= limit) return 0;
    text += (char)c;
    return 1;
  }
  int available() override { return (int)(text.size() - pos); }
  int read() override { return pos < text.size() ? (uint8_t)text[pos++] : -1; }
  int peek() override { return pos < text.size() ? (uint8_t)text[pos] : -1; }
  void flush() override {}
  std::string text;
  size_t pos = 0;
  size_t limit = SIZE_MAX;
};

static std::string randomText(size_t len) {
  static std::mt19937 random(1);
  std::string s(len, 0);
  for (char &c : s) c = (char)random();
  return s;
}

static std::string download(TinySFTPClient &c, const char *path) {
  Text t;
  return c.get(path, t) ? t.text : "failed";
}

TEST(sftp_files_transfer) {
  TestSFTP c;
  CHECK(!c.isActive() && !c.exists("a") && c.lastStatus() == SFTPStatus::NoConnection);
  CHECK(c.begin() && c.isActive() && c.lastStatus() == SFTPStatus::Ok);
  for (size_t size : {0, 1, 255, 256, 257, 511, 512, 513, 32767, 32768, 32769, 1000000}) {
    Text t(randomText(size));
    CHECK(c.put(t, "data"));
    CHECK(download(c, "data") == t.text);
    SFTPInfo info;
    CHECK(c.info("data", info) && info.size == size && !info.is_directory && info.modified > 1600000000);
  }
  Text small;
  small.limit = 1000;
  CHECK(!c.get("data", small) && c.lastStatus() == SFTPStatus::LocalError);
  CHECK(!c.get("missing", small) && c.lastStatus() == SFTPStatus::NoSuchFile);
  Text t("x");
  CHECK(!c.put(t, "missing/x") && c.lastStatus() == SFTPStatus::NoSuchFile);
  CHECK(!c.put(t, "/dev/full") && c.lastStatus() == SFTPStatus::Failure);
  CHECK(c.exists("data"));
}

TEST(sftp_files_write) {
  TestSFTP c;
  CHECK(c.begin());
  SFTPFile a = c.open("a", SFTPMode::Write), b = c.open("b", SFTPMode::Write);
  CHECK(a && b);
  // Both files are written alternately, in small and large blocks
  std::string text_a, text_b, block = randomText(70000);
  for (int i = 0; i < 300; i++) {
    CHECK(a.write((uint8_t)i) == 1);
    text_a += (char)i;
    size_t n = i % 50 == 0 ? block.size() : i;
    CHECK(b.write((const uint8_t *)block.data(), n) == n);
    text_b += block.substr(0, n);
  }
  CHECK(a.position() == 300 && b.size() == text_b.size());
  CHECK(a.sync() && download(c, "a") == text_a);
  CHECK(a.seek(10) && a.print("XY") == 2 && a.close() && b.close());
  text_a[10] = 'X';
  text_a[11] = 'Y';
  CHECK(download(c, "a") == text_a && download(c, "b") == text_b);

  SFTPFile f = c.open("a", SFTPMode::Append);
  CHECK(f && f.position() == 300 && !f.seek(0) && f.read() == -1);
  CHECK(f.println("end") == 5 && f.close());
  CHECK(!f.close() && !f && f.write('x') == 0);
  CHECK(download(c, "a") == text_a + "end\r\n");
  // An error can be reported by a later call
  SFTPFile full = c.open("/dev/full", SFTPMode::Write);
  CHECK(full && full.print("x") == 1 && !full.sync() && full.print("x") == 0);
  CHECK(!full.close() && c.lastStatus() == SFTPStatus::Failure);
}

TEST(sftp_files_read) {
  TestSFTP c;
  CHECK(c.begin());
  Text t(randomText(100000)), u("second file");
  CHECK(c.put(t, "t") && c.put(u, "u"));
  SFTPFile f = c.open("t"), g = c.open("u");
  CHECK(f.size() == 100000 && f.available() == 100000 && g.available() == 11);
  CHECK(f.write('x') == 0);
  std::string s;
  for (int i = 0; i < 3000; i++) {  // single bytes, and another file in between
    if (i % 100 == 0) CHECK(f.peek() == (uint8_t)t.text[i]);
    s += (char)f.read();
    if (i % 400 == 0) CHECK(g.read() == u.text[i / 400]);
  }
  CHECK(s == t.text.substr(0, 3000));
  uint8_t buffer[5000];
  CHECK(f.seek(98000) && f.read(buffer, sizeof(buffer)) == 2000);
  CHECK(memcmp(buffer, t.text.data() + 98000, 2000) == 0);
  CHECK(f.available() == 0 && f.read() == -1 && f.peek() == -1 && f.read(buffer, 10) == 0);
  CHECK(f.seek(5) && f.read() == (uint8_t)t.text[5]);
  SFTPFile h = std::move(f);  // in the middle of a request
  CHECK(!f && h && h.read() == (uint8_t)t.text[6]);
  h = std::move(g);
  CHECK(h.read() == u.text[8]);
  CHECK(!c.open("missing") && c.lastStatus() == SFTPStatus::NoSuchFile);
  CHECK(c.begin());  // files of the last session are closed
  CHECK(!h && h.read() == -1 && !h.close());
}

TEST(sftp_files_directories) {
  TestSFTP c;
  CHECK(c.begin());
  CHECK(c.mkdir("dir") && !c.mkdir("dir") && c.lastStatus() == SFTPStatus::Failure);
  for (int i = 0; i < 250; i++) {  // more than one message
    Text t(std::string(i, 'x'));
    CHECK(c.put(t, ("dir/file" + std::to_string(i)).c_str()));
  }
  CHECK(c.mkdir("dir/sub"));
  std::map<std::string, SFTPInfo> found;
  bool busy = false;
  CHECK(c.list("dir", [&](const SFTPInfo &info) {
    found[info.name] = info;
    busy = !c.exists("dir") && c.lastStatus() == SFTPStatus::Busy;
  }));
  CHECK(found.size() == 251 && busy);
  CHECK(found["file77"].size == 77 && !found["file77"].is_directory && found["sub"].is_directory);
  CHECK(!c.list("missing", [](const SFTPInfo &) {}) && c.lastStatus() == SFTPStatus::NoSuchFile);
  CHECK(!c.rmdir("dir") && c.rmdir("dir/sub") && !c.exists("dir/sub"));
  CHECK(c.rename("dir/file5", "five") && c.exists("five") && !c.exists("dir/file5"));
  CHECK(!c.rename("five", "dir/file6"));
  CHECK(c.remove("five") && !c.remove("five") && c.lastStatus() == SFTPStatus::NoSuchFile);
  CHECK(c.info("dir", found["x"]) && found["x"].is_directory);
}

TEST(sftp_files_lost_connection) {
  TestSFTP c;
  Text t(randomText(200000));
  CHECK(c.begin() && c.put(t, "t"));
  SFTPFile f = c.open("t"), w = c.open("w", SFTPMode::Write);
  CHECK(f.read() >= 0);
  c.server.stop();
  uint8_t block[60000];
  CHECK(f.read(block, sizeof(block)) == -1 && c.lastStatus() == SFTPStatus::ConnectionLost);
  CHECK(!w.sync() && !w.close() && !c.isActive() && !c.exists("t"));
  CHECK(c.begin() && c.exists("t"));
}

// The answers of the server are modified: every call must return, without invalid memory access
static void fuzz(unsigned seed, int count) {
  std::mt19937 random(seed);
  TestSFTP c;
  c.setTimeout(20);
  Text data(randomText(5000));
  CHECK(c.begin() && c.mkdir("dir") && c.put(data, "dir/a"));
  int failures = 0;
  for (int i = 0; i < count; i++) {
    int skip = random() % 40;
    c.server.filter = [&](std::string &s) {
      if (skip-- > 0) return;
      skip = random() % 40;
      size_t pos = random() % (random() % 2 ? s.size() : std::min<size_t>(s.size(), 24));
      switch (random() % 4) {
        case 0: s[pos] ^= 1 << random() % 8; break;
        case 1: s[pos] = (char)(random() % 2 ? 0xFF : 0); break;
        case 2: s.erase(pos, random() % 8 + 1); break;
        default: s.insert(pos, randomText(random() % 8 + 1));
      }
    };
    if (!c.isActive() && !c.begin()) continue;
    data.pos = 0;
    Text out;
    SFTPInfo info;
    bool ok = c.put(data, "dir/b");
    ok = c.get("dir/a", out) && ok;
    ok = c.list("dir", [&](const SFTPInfo &e) { out.print(e.name); }) && ok;
    ok = c.info("dir", info) && ok;
    SFTPFile f = c.open("dir/a"), g = c.open("dir/c", SFTPMode::Append);
    for (int j = 0; j < 20; j++) {
      f.seek(random() % 6000);
      f.read();
      f.peek();
      g.print("some text");
    }
    ok = g.close() && ok;
    c.remove("dir/c");
    if (!ok) failures++;
  }
  CHECK(failures > count / 10);
  c.server.filter = nullptr;
  c.setTimeout(5000);
  CHECK(c.begin() && c.exists("dir/a"));
}
TEST(sftp_fuzz_1) { fuzz(1, 400); }
TEST(sftp_fuzz_2) { fuzz(2, 400); }
