// Tests of the command line parser and of the execution of commands.
#include <Arduino.h>
#include <random>
#include "TinySSH.h"
#include "test_main.h"

using namespace tinyssh;

class TextPrint : public Print {
 public:
  size_t write(uint8_t c) override {
    text += (char)c;
    return 1;
  }
  std::string text;
};

static std::string last;
static int errors = 0;
static bool cmdRecord(Str &cmd, Vector<Str> parameters, Print &, CommandServer *) {
  last = std::string(cmd.c_str()) + ":";
  for (auto &p : parameters) last += std::string(p.c_str()) + "|";
  return true;
}
static bool cmdFail(Str &, Vector<Str>, Print &, CommandServer *) { return false; }
static bool onError(Str &, Vector<Str>, Print &, CommandServer *) {
  errors++;
  return true;
}

class TestCommands : public CommandServer {
 public:
  TestCommands() {
    addCommand("help", cmd_help);
    addCommand("cmd", cmdRecord, "(text): records the parameters");
    addCommand("cli.play", cmdRecord);
    addCommand("fail", cmdFail);
    setErrorCallback(onError);
  }
  bool begin() override { return true; }
  void end() override {}
  bool processCommand() override { return false; }
  /// Returns the recorded call, or the output in brackets if the command has failed
  std::string run(const std::string &line) {
    // exact size, so that the sanitizer finds any access outside of the line
    std::vector<char> copy(line.begin(), line.end());
    copy.push_back(0);
    TextPrint out;
    last.clear();
    ok = processLine(copy.data(), out);
    output = out.text;
    return ok ? last : "[" + out.text.substr(0, out.text.find('\r')) + "]";
  }
  bool ok = false;
  std::string output;
};

TEST(commands_syntax) {
  TestCommands c;
  CHECK(c.run("cmd") == "cmd:");
  CHECK(c.run("  CMD  a   b ") == "CMD:a|b|");
  CHECK(c.run("cmd a,b c") == "cmd:a,b|c|");
  CHECK(c.run("cmd 'a b' \"c 'd'\" e") == "cmd:a b|c 'd'|e|");
  CHECK(c.run("cmd 'a'b") == "cmd:a|b|");
  CHECK(c.run("cmd '' x") == "cmd:|x|");
  CHECK(c.run("cmd it's") == "cmd:it's|");
  CHECK(c.run("cmd a (b)") == "cmd:a|(b)|");
  CHECK(c.run("cmd()") == "cmd:" && c.run("cmd( )") == "cmd:");
  CHECK(c.run("cmd(a,,b)") == "cmd:a||b|");
  CHECK(c.run("cmd( a b , 'c,)' )") == "cmd:a b|c,)|");
  CHECK(c.run("cmd(a,)") == "cmd:a||");
  CHECK(c.run("cli.play(\"1\")") == "cli.play:1|");
}

TEST(commands_errors) {
  TestCommands c;
  errors = 0;
  CHECK(c.run("cmd(a") == "[Error: ')' is missing]");
  CHECK(c.run("cmd(") == "[Error: ')' is missing]");
  CHECK(c.run("cmd('a' b)") == "[Error: ')' is missing]");
  CHECK(c.run("cmd 'a") == "[Error: quote is missing]");
  CHECK(c.run("nothing x") == "[Invalid command: 'nothing' - type 'help' for a list of commands]");
  CHECK(c.run("cmd 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17") == "[Error: too many parameters]");
  c.run("fail");
  CHECK(!c.ok && errors == 7);
  CHECK(c.run("") == "" && c.ok && c.run("   ") == "" && c.ok);
  c.run("help");
  CHECK(c.output.find("cmd") != std::string::npos && c.output.find("fail") != std::string::npos);
  c.run("help cmd");
  CHECK(c.output == "cmd (text): records the parameters\r\n");
}

TEST(commands_random_lines) {
  TestCommands c;
  std::mt19937 random(5);
  const char chars[] = "cmd() ,'\"\tab";
  for (int i = 0; i < 100000; i++) {
    std::string line = random() % 2 ? "cmd" : "";
    for (int n = random() % 20; n > 0; n--) line += chars[random() % (sizeof(chars) - 1)];
    c.run(line);
  }
}

TEST(commands_str) {
  Str s("Hello");
  CHECK(s == "Hello" && s != "hello" && s.equalsIgnoreCase("hELLO") && !s.equalsIgnoreCase("hell"));
  CHECK(!s.equalsIgnoreCase("hello1") && s.startsWith("He") && s.endsWith("lo") && !s.endsWith("xHello"));
  CHECK(s.length() == 5 && Str(nullptr).isEmpty() && Str("-12").toInt() == -12);
  CHECK(Vector<Str>()[3].isEmpty());
}
