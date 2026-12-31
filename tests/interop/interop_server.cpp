// Server for the tests with the OpenSSH client.
// Usage: interop_server port host_key_file authorized_key_file sftp_directory
// Accepts tester/secret and the key. Ends with the command "quit".
#include <Arduino.h>
#include <WiFi.h>
#include <fstream>
#include <sstream>
#include "../test_fs.h"
#include "TinySFTPServer.h"

static bool running = true;

static std::string readFile(const char *name) {
  std::ifstream in(name);
  std::stringstream text;
  text << in.rdbuf();
  return text.str();
}

static bool cmdPing(tinyssh::Str &, tinyssh::Vector<tinyssh::Str> parameters, Print &out, tinyssh::CommandServer *) {
  out.print("pong");
  for (auto &p : parameters) {
    out.print(" ");
    out.print(p.c_str());
  }
  out.print("\n");
  return true;
}
static bool cmdFail(tinyssh::Str &, tinyssh::Vector<tinyssh::Str>, Print &, tinyssh::CommandServer *) { return false; }
static bool cmdQuit(tinyssh::Str &, tinyssh::Vector<tinyssh::Str>, Print &, tinyssh::CommandServer *) {
  running = false;
  return true;
}
static bool cmdBig(tinyssh::Str &, tinyssh::Vector<tinyssh::Str> parameters, Print &out, tinyssh::CommandServer *) {
  int n = atoi(parameters[0].c_str());
  uint8_t line[1000];
  memset(line, 'x', sizeof(line));
  for (; n > 0; n -= sizeof(line)) {
    if (out.write(line, sizeof(line)) != sizeof(line)) return false;
  }
  return true;
}
// Counts the bytes of the input until its end
static bool cmdCount(tinyssh::Str &, tinyssh::Vector<tinyssh::Str>, Print &out, tinyssh::CommandServer *) {
  tinyssh::SSHServerSession &session = static_cast<tinyssh::SSHServerSession &>(out);
  long n = 0;
  while (session.available() > 0 || !session.inputEnded()) {
    while (session.read() >= 0) n++;
  }
  out.print(n);
  out.print("\n");
  return true;
}

int run(int argc, char **argv) {
  if (argc != 5) return 2;
  TinySSHLogger.begin(Serial, TinySSHLogLevel::Info);
  WiFiServer wifi(atoi(argv[1]));
  TinySSHServer<WiFiServer, WiFiClient> server(wifi);
  TextModeFS files(argv[4]);
  TinySFTPServer sftp(files);
  if (!server.addSubsystem("sftp", sftp)) return 7;
  if (!server.setHostKeyText(readFile(argv[2]).c_str())) return 3;
  if (!server.addUser("tester", "secret")) return 4;
  if (!server.addAuthorizedKey("tester", readFile(argv[3]).c_str())) return 5;
  server.addCommand("ping", cmdPing);
  server.addCommand("fail", cmdFail);
  server.addCommand("big", cmdBig);
  server.addCommand("count", cmdCount);
  server.addCommand("quit", cmdQuit);
  if (!server.begin()) return 6;
  while (running) server.processCommand();
  server.end();
  return 0;
}
