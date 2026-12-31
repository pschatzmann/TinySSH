// Detection of a peer that has disappeared. TINYSSH_KEEPALIVE_MS is short in this program.
#include "fixture.h"
#include "test_main.h"

using namespace tinyssh;

static bool cmdSleep(Str &, Vector<Str>, Print &out, CommandServer *) {
  delay(TINYSSH_KEEPALIVE_MS * 6);
  out.print("awake");
  return true;
}
static bool cmdPing(Str &, Vector<Str>, Print &out, CommandServer *) {
  out.print("pong");
  return true;
}
static std::atomic<bool> silent;
static bool cmdVanish(Str &, Vector<Str>, Print &, CommandServer *) {
  silent = true;
  return true;
}
static bool cmdRead(Str &, Vector<Str>, Print &out, CommandServer *) {
  auto &session = static_cast<SSHServerSession &>(out);
  uint32_t start = millis();
  while (!session.inputEnded() && millis() - start < 10000) session.read();
  return true;
}

TEST(timeouts_long_command) {
  Fixture f;
  f.server.addCommand("sleep", cmdSleep);
  f.server.addCommand("ping", cmdPing);
  CHECK(f.server.begin());
  f.startThread();
  CHECK(f.connect() && f.client.shell());
  f.client.print("sleep\r");
  f.client.flush();
  // The client does not answer at once
  delay(TINYSSH_KEEPALIVE_MS * 6 + TINYSSH_KEEPALIVE_MS / 2);
  CHECK(f.expect("awake"));
  f.client.print("ping\r");
  CHECK(f.expect("pong"));
}

TEST(timeouts_client_disappears) {
  Fixture f;
  CHECK(f.server.begin() && f.connect());
  uint32_t start = millis();
  while (f.server.count() > 0 && millis() - start < TINYSSH_KEEPALIVE_MS * 10) f.server.processCommand();
  CHECK(f.server.count() == 0);
  CHECK(millis() - start >= TINYSSH_KEEPALIVE_MS * 3);
}

TEST(timeouts_client_disappears_in_command) {
  Fixture f;
  f.server.addCommand("read", cmdRead);
  CHECK(f.server.begin() && f.connect());
  uint32_t start = millis();
  f.client.execute("read");  // the server runs in this call, so the client cannot answer
  while (f.server.count() > 0 && millis() - start < 9000) f.server.processCommand();
  CHECK(f.server.count() == 0 && millis() - start < 9000);
}

TEST(timeouts_server_disappears) {
  Fixture f;
  silent = false;
  f.filter = [](int side, std::string &data) {
    if (side == 1 && silent) data.clear();
  };
  f.server.addCommand("vanish", cmdVanish);
  CHECK(f.server.begin() && f.connect());
  uint32_t start = millis();
  f.run("vanish");
  CHECK(f.status == -1 && f.client.lastError() == SSHError::Timeout);
  CHECK(millis() - start < TINYSSH_KEEPALIVE_MS * 20);
}
