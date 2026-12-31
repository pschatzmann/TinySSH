// Client for the tests with the OpenSSH server.
// Usage: interop_client port user key_file fingerprint empty_directory
#include <Arduino.h>
#include <WiFi.h>
#include <fstream>
#include <sstream>
#include "TinySFTPClient.h"

static int failed = 0;

static void check(bool ok, const char *name) {
  printf("%s: %s\n", ok ? "ok" : "FAILED", name);
  if (!ok) failed++;
}

class StringPrint : public Print {
 public:
  size_t write(uint8_t c) override {
    text += (char)c;
    return 1;
  }
  std::string text;
};

int run(int argc, char **argv) {
  if (argc != 6) return 2;
  uint16_t port = (uint16_t)atoi(argv[1]);
  std::ifstream in(argv[3]);
  std::stringstream key;
  key << in.rdbuf();
  TinySSHLogger.begin(Serial, TinySSHLogLevel::Info);

  WiFiClient wifi;
  wifi.setTimeout(20);
  TinySSHClient client(wifi);
  check(client.setPrivateKeyText(key.str().c_str()), "read key");
  check(!client.connect("127.0.0.1", port, argv[2]), "unknown host key is refused");
  check(client.lastError() == tinyssh::SSHError::HostKeyRejected, "error code");
  check(std::string(client.hostKeyFingerprint()) == argv[4], "fingerprint");
  check(client.setHostKey(argv[4]), "set host key");
  check(client.connect("127.0.0.1", port, argv[2]), "login with key");
  if (!client.loggedIn()) {
    printf("error: %s\n", client.errorText());
    return 1;
  }

  StringPrint out;
  check(client.execute("echo hello; echo problem >&2; exit 7", out) == 7, "exit status");
  check(out.text.find("hello\n") != std::string::npos && out.text.find("problem\n") != std::string::npos, "output");

  // The server renews the keys during this transfer
  out.text.clear();
  check(client.execute("head -c 3000000 /dev/zero | tr '\\0' 'x'", out) == 0, "large output");
  check(out.text == std::string(3000000, 'x'), "large output content");

  check(client.execute("wc -c"), "start command with input");
  std::string block(1000, 'y');
  size_t sent = 0;
  for (int i = 0; i < 1000; i++) sent += client.write((const uint8_t *)block.data(), block.size());
  client.sendEof();
  std::string text;
  while (client.connected()) {
    int c = client.read();
    if (c > 0) text += (char)c;
  }
  check(sent == 1000000 && atoi(text.c_str()) == 1000000, "large input");

  check(client.shell(), "shell");
  client.print("echo $((40+2)); exit\n");
  text.clear();
  while (client.connected()) {
    int c = client.read();
    if (c > 0) text += (char)c;
  }
  check(text.find("42") != std::string::npos, "shell output");

  // SFTP: the server renews the keys during the transfers
  TinySFTPClient sftp(client);
  std::string path = std::string(argv[5]) + "/data";
  check(sftp.begin(), "start SFTP");
  std::string data;
  for (int i = 0; i < 300000; i++) data += std::to_string(i % 997) + ",";
  SFTPFile file = sftp.open(path.c_str(), SFTPMode::Write);
  uint32_t start = millis();
  check(file.write((const uint8_t *)data.data(), data.size()) == data.size() && file.close(), "SFTP upload");
  uint32_t middle = millis();
  out.text.clear();
  check(sftp.get(path.c_str(), out) && out.text == data, "SFTP download");
  printf("%d bytes: upload %d ms, download %d ms\n", (int)data.size(), (int)(middle - start), (int)(millis() - middle));
  check(!sftp.exists("/does/not/exist") && sftp.lastStatus() == SFTPStatus::NoSuchFile, "SFTP status");
  sftp.end();
  check(client.execute(("wc -c < " + path).c_str(), out) == 0, "command after SFTP");
  check(sftp.begin() && sftp.remove(path.c_str()), "SFTP again");
  check(client.execute("true", out) == 0 && !sftp.isActive() && !sftp.exists(path.c_str()), "a command ends SFTP");
  check(!client.subsystem("unknown") && client.loggedIn(), "unknown subsystem");
  client.stop();
  check(!sftp.begin(), "SFTP without connection");

  uint8_t seed[32];
  client.createPrivateKey(seed);
  check(!client.connect("127.0.0.1", port, argv[2]), "unknown key is refused");
  check(client.lastError() == tinyssh::SSHError::AuthenticationFailed, "error code");
  check(!client.connect("127.0.0.1", port, argv[2], "wrong password"), "wrong password is refused");
  printf("%d failed\n", failed);
  return failed == 0 ? 0 : 1;
}
