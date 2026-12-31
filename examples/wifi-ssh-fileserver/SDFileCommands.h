/**
 * @file SDFileCommands.h
 * @brief File commands for the SD library of the ESP32.
 *
 * The SD library has no current directory, so cd and pwd are simulated. The current directory
 * is shared by all connections.
 */
#pragma once
#include <SD.h>
#include "TinySSHServer.h"

class SDFileCommands {
 public:
  typedef tinyssh::Str Str;
  typedef tinyssh::Vector<tinyssh::Str> Parameters;
  typedef tinyssh::CommandServer Server;

  /// Registers all commands
  static void addCommands(Server& server) {
    server.addCommand("ls", ls, "[DIRECTORY]: Lists the files");
    server.addCommand("cd", cd, "DIRECTORY: Changes the current directory");
    server.addCommand("pwd", pwd, ": Prints the current directory");
    server.addCommand("cat", cat, "FILE: Prints a file");
    server.addCommand("head", head, "[-n LINES] FILE: Prints the first lines of a file");
    server.addCommand("write", write, "FILE [TEXT...]: Writes each text as a line, or the input of ssh");
    server.addCommand("touch", touch, "FILE: Creates an empty file");
    server.addCommand("cp", cp, "SOURCE DESTINATION: Copies a file");
    server.addCommand("mv", mv, "SOURCE DESTINATION: Renames a file or directory");
    server.addCommand("rm", rm, "[-r] FILE: Removes a file, or with -r a directory");
    server.addCommand("mkdir", mkdir, "DIRECTORY: Creates a directory");
    server.addCommand("df", df, ": Prints the size of the card");
  }

  static bool ls(Str& cmd, Parameters par, Print& out, Server* self) {
    if (par.size() > 1) return usage(cmd, out, self);
    String path = resolve(par[0].c_str());
    File dir = SD.open(path.c_str());
    if (!dir) return error(out, "not found", path);
    if (!dir.isDirectory()) return error(out, "not a directory", path);
    while (File entry = dir.openNextFile()) {
      char size[16] = "<DIR>";
      if (!entry.isDirectory()) snprintf(size, sizeof(size), "%lu", (unsigned long)entry.size());
      for (int j = strlen(size); j < 12; j++) out.print(' ');
      out.print(size);
      out.print("  ");
      out.println(entry.name());
    }
    return true;
  }

  static bool cd(Str& cmd, Parameters par, Print& out, Server* self) {
    if (par.size() != 1) return usage(cmd, out, self);
    String path = resolve(par[0].c_str());
    if (!isDirectory(path)) return error(out, "not a directory", path);
    current() = path;
    return true;
  }

  static bool pwd(Str& cmd, Parameters par, Print& out, Server* self) {
    if (!par.empty()) return usage(cmd, out, self);
    out.println(current());
    return true;
  }

  static bool cat(Str& cmd, Parameters par, Print& out, Server* self) {
    if (par.size() != 1) return usage(cmd, out, self);
    File file;
    if (!openFile(par[0], file, out)) return false;
    uint8_t buffer[256];
    size_t len;
    while ((len = file.read(buffer, sizeof(buffer))) > 0) {
      if (out.write(buffer, len) != len) return false;  // the client is gone
    }
    return true;
  }

  static bool head(Str& cmd, Parameters par, Print& out, Server* self) {
    long lines = 10;
    if (par.size() == 3 && par[0] == "-n") {
      lines = par[1].toInt();
    } else if (par.size() != 1) {
      return usage(cmd, out, self);
    }
    File file;
    if (!openFile(par[par.size() - 1], file, out)) return false;
    while (lines > 0 && file.available()) {
      uint8_t c = (uint8_t)file.read();
      if (out.write(c) != 1) return false;
      if (c == '\n') lines--;
    }
    return true;
  }

  static bool write(Str& cmd, Parameters par, Print& out, Server* self) {
    auto& session = static_cast<tinyssh::SSHServerSession&>(out);
    // A terminal has no end of the input
    if (par.empty() || (par.size() == 1 && session.isTerminal())) return usage(cmd, out, self);
    String path = resolve(par[0].c_str());
    File file;
    if (!createFile(path, file, out)) return false;
    if (par.size() == 1) return upload(session, file, path);
    for (int j = 1; j < par.size(); j++) {
      size_t len = par[j].length();
      if (file.print(par[j].c_str()) != len || file.println() != 2) return error(out, "write failed", path);
    }
    return true;
  }

  static bool touch(Str& cmd, Parameters par, Print& out, Server* self) {
    if (par.size() != 1) return usage(cmd, out, self);
    String path = resolve(par[0].c_str());
    if (SD.exists(path.c_str())) return true;
    File file;
    return createFile(path, file, out);
  }

  static bool cp(Str& cmd, Parameters par, Print& out, Server* self) {
    if (par.size() != 2) return usage(cmd, out, self);
    String path = resolve(par[1].c_str());
    // FAT names are not case sensitive
    if (path.equalsIgnoreCase(resolve(par[0].c_str()))) return error(out, "same file", path);
    File from, to;
    if (!openFile(par[0], from, out) || !createFile(path, to, out)) return false;
    uint8_t buffer[512];
    size_t len;
    while ((len = from.read(buffer, sizeof(buffer))) > 0) {
      if (to.write(buffer, len) != len) return error(out, "write failed", path);
    }
    return true;
  }

  static bool mv(Str& cmd, Parameters par, Print& out, Server* self) {
    if (par.size() != 2) return usage(cmd, out, self);
    String from = resolve(par[0].c_str()), to = resolve(par[1].c_str());
    if (!SD.exists(from.c_str())) return error(out, "not found", from);
    if (SD.exists(to.c_str())) return error(out, "exists already", to);
    return SD.rename(from.c_str(), to.c_str()) || error(out, "could not be renamed", from);
  }

  static bool rm(Str& cmd, Parameters par, Print& out, Server* self) {
    const bool recursive = par[0] == "-r";
    if (par.size() != (recursive ? 2 : 1) || par[par.size() - 1].isEmpty()) return usage(cmd, out, self);
    String path = resolve(par[par.size() - 1].c_str());
    if (path == "/") return error(out, "cannot be removed", path);
    if (!SD.exists(path.c_str())) return error(out, "not found", path);
    if (isDirectory(path)) {
      if (!recursive) return error(out, "is a directory: use -r", path);
      return removeDirectory(path) || error(out, "could not be removed", path);
    }
    return SD.remove(path.c_str()) || error(out, "could not be removed", path);
  }

  static bool mkdir(Str& cmd, Parameters par, Print& out, Server* self) {
    if (par.size() != 1) return usage(cmd, out, self);
    String path = resolve(par[0].c_str());
    if (SD.exists(path.c_str())) return error(out, "exists already", path);
    return SD.mkdir(path.c_str()) || error(out, "could not be created", path);
  }

  static bool df(Str& cmd, Parameters par, Print& out, Server* self) {
    if (!par.empty()) return usage(cmd, out, self);
    const uint64_t total = SD.totalBytes(), used = SD.usedBytes();
    out.print("Total MB: ");
    out.println((unsigned long)(total / 1048576));
    out.print("Used MB:  ");
    out.println((unsigned long)(used / 1048576));
    out.print("Free MB:  ");
    out.println((unsigned long)((total - used) / 1048576));
    return true;
  }

 private:
  /// The current directory
  static String& current() {
    static String path = "/";
    return path;
  }

  static bool usage(Str& cmd, Print& out, Server*) {
    out.print("Wrong parameters: see help ");
    out.println(cmd.c_str());
    return false;
  }

  static bool error(Print& out, const char* text, const String& path) {
    out.print("Error: ");
    out.print(path);
    out.print(": ");
    out.println(text);
    return false;
  }

  /// Provides the absolute path without . and ..
  static String resolve(const char* name) {
    String path = *name == '/' ? String("") : current();
    if (path == "/") path = "";
    while (*name != 0) {
      const char* end = strchr(name, '/');
      size_t len = end == nullptr ? strlen(name) : (size_t)(end - name);
      if (len == 2 && strncmp(name, "..", 2) == 0) {
        int pos = path.lastIndexOf('/');
        path = pos > 0 ? path.substring(0, pos) : String("");
      } else if (len > 0 && !(len == 1 && *name == '.')) {
        path += "/";
        for (size_t j = 0; j < len; j++) path += name[j];
      }
      name += end == nullptr ? len : len + 1;
    }
    return path.length() == 0 ? String("/") : path;
  }

  static bool isDirectory(const String& path) {
    File file = SD.open(path.c_str());
    return file && file.isDirectory();
  }

  /// Opens an existing file
  static bool openFile(const Str& name, File& file, Print& out) {
    String path = resolve(name.c_str());
    if (!SD.exists(path.c_str())) return error(out, "not found", path);
    file = SD.open(path.c_str());
    if (!file) return error(out, "could not be opened", path);
    if (file.isDirectory()) return error(out, "is a directory", path);
    return true;
  }

  /// Creates a file or replaces its content
  static bool createFile(const String& path, File& file, Print& out) {
    if (SD.exists(path.c_str()) && isDirectory(path)) return error(out, "is a directory", path);
    file = SD.open(path.c_str(), FILE_WRITE);
    return file ? true : error(out, "could not be created", path);
  }

  /// Writes the input of the ssh command to the file
  static bool upload(tinyssh::SSHServerSession& session, File& file, const String& path) {
    const uint32_t timeout = 30000;
    uint8_t buffer[512];
    uint32_t last = millis();
    while (true) {
      size_t len = 0;
      while (len < sizeof(buffer) && session.available() > 0) buffer[len++] = (uint8_t)session.read();
      if (len > 0) {
        if (file.write(buffer, len) != len) return error(session, "write failed", path);
        last = millis();
      } else if (session.inputEnded()) {
        return session.alive();
      } else if (millis() - last > timeout) {
        return error(session, "no more data received", path);
      } else {
        delay(1);
      }
    }
  }

  /// Removes a directory with its content. Only one directory is open at a time, because the
  /// number of open files is limited
  static bool removeDirectory(const String& path) {
    while (true) {
      String name;
      bool is_directory = false;
      {
        File dir = SD.open(path.c_str());
        if (!dir) return false;
        File entry = dir.openNextFile();
        if (entry) {
          name = entry.path();
          is_directory = entry.isDirectory();
        }
      }
      if (name.length() == 0) return SD.rmdir(path.c_str());
      if (!(is_directory ? removeDirectory(name) : SD.remove(name.c_str()))) return false;
    }
  }
};
