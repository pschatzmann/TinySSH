/**
 * @file commands.h
 * Command line interface: registration, parsing and execution of commands.
 */
#pragma once

#include <Arduino.h>
#include <ctype.h>
#include <stdlib.h>
#include <string.h>
#include "logger.h"
#include "memory.h"

namespace tinyssh {

/**
 * @brief Text of a command line. It is always terminated and never null.
 *
 * The object refers to the command line and does not copy it, so it is only valid until the
 * command returns.
 */
class Str {
 public:
  Str() = default;
  /** Refers to a text. */
  Str(const char *text) : text_(text == nullptr ? "" : text) {}

  /** The text. */
  const char *c_str() const { return text_; }
  /** Number of characters. */
  int length() const { return (int)strlen(text_); }
  /** True if there are no characters. */
  bool isEmpty() const { return *text_ == 0; }
  /** Compares with a text. */
  bool equals(const char *other) const { return strcmp(text_, other) == 0; }
  /** Compares with a text and ignores the case. */
  bool equalsIgnoreCase(const char *other) const {
    const char *a = text_;
    for (; *a != 0 && tolower((unsigned char)*a) == tolower((unsigned char)*other); a++) other++;
    return *a == 0 && *other == 0;
  }
  /** Checks the beginning of the text. */
  bool startsWith(const char *other) const { return strncmp(text_, other, strlen(other)) == 0; }
  /** Checks the end of the text. */
  bool endsWith(const char *other) const {
    size_t n = strlen(text_), m = strlen(other);
    return n >= m && strcmp(text_ + n - m, other) == 0;
  }
  /** Converts the text to an integer; 0 if it is not a number. */
  long toInt() const { return strtol(text_, nullptr, 10); }
  /** Converts the text to a floating point number; 0 if it is not a number. */
  float toFloat() const { return (float)atof(text_); }

  /** Compares with a text. */
  bool operator==(const char *other) const { return equals(other); }
  /** Compares with a text. */
  bool operator!=(const char *other) const { return !equals(other); }
  /** A character. The index must be valid. */
  char operator[](int index) const { return text_[index]; }

 private:
  const char *text_ = "";
};

/** @brief List with up to TINYSSH_MAX_PARAMETERS elements, which are stored in the object. */
template <class T>
class Vector {
 public:
  /** Number of elements. */
  int size() const { return size_; }
  /** True if there are no elements. */
  bool empty() const { return size_ == 0; }
  /** Adds an element. Returns false if the list is full. */
  bool push_back(const T &value) {
    if (size_ >= TINYSSH_MAX_PARAMETERS) return false;
    data_[size_++] = value;
    return true;
  }
  /** Returns an element, or an empty one if the index is not valid. */
  T operator[](int index) const { return index >= 0 && index < size_ ? data_[index] : T(); }
  /** First element. */
  const T *begin() const { return data_; }
  /** Position after the last element. */
  const T *end() const { return data_ + size_; }

 private:
  T data_[TINYSSH_MAX_PARAMETERS];
  int size_ = 0;
};

/**
 * @brief Base class of the server: manages and executes the commands.
 *
 * Syntax: `cmd par1 par2` or `cmd(par1, par2)`. Parameters with blanks or separators are
 * written in single or double quotes. The name of the command is not case sensitive.
 */
class CommandServer {
 public:
  /// Function of a command: returns true if it was successful
  typedef bool (*CommandCallback)(Str &cmd, Vector<Str> parameters, Print &out, CommandServer *self);

  CommandServer() = default;
  CommandServer(const CommandServer &) = delete;
  CommandServer &operator=(const CommandServer &) = delete;

  virtual ~CommandServer() {
    while (first_ != nullptr) {
      Command *next = first_->next;
      deleteObject(first_);
      first_ = next;
    }
  }

  /// Start the server
  virtual bool begin() = 0;
  /// Stop the server
  virtual void end() = 0;
  /// Process the next command: call in loop()
  virtual bool processCommand() = 0;

  /// Add a new command. The texts must remain valid. Returns false if there is not enough memory
  bool addCommand(const char *cmd, CommandCallback cb, const char *parameter_help = "") {
    Command *command = createObject<Command>();
    if (command == nullptr || cmd == nullptr || cb == nullptr) {
      deleteObject(command);
      return false;
    }
    command->cmd = cmd;
    command->callback = cb;
    command->parameter_help = parameter_help == nullptr ? "" : parameter_help;
    Command **end = &first_;
    while (*end != nullptr) end = &(*end)->next;
    *end = command;
    return true;
  }

  /// Defines the maximum length of a command line for new connections (default 256)
  void setMaxInputBufferSize(int size) { max_input_buffer_size = size; }

  /// Defines a reference object which can be used in the callback
  void setReference(void *reference) { p_reference = reference; }

  /// Returns the reference object which can be used in the callback
  void *getReference() { return p_reference; }

  /// Defines a callback which is called when a command has failed
  void setErrorCallback(CommandCallback cb) { error_callback = cb; }

 protected:
  /// A registered command
  struct Command {
    const char *cmd = "";  ///< Name
    const char *parameter_help = "";  ///< Help text
    CommandCallback callback = nullptr;  ///< Function that executes the command
    Command *next = nullptr;  ///< Next command of the list
  };

  int max_input_buffer_size = TINYSSH_MAX_INPUT_BUFFER_SIZE;  ///< Longest command line
  void *p_reference = nullptr;  ///< Reference for the callbacks
  CommandCallback error_callback = nullptr;  ///< Called when a command has failed

  /// Finds a command by name
  const Command *findCommand(const Str &cmd) const {
    for (const Command *c = first_; c != nullptr; c = c->next) {
      if (cmd.equalsIgnoreCase(c->cmd)) return c;
    }
    return nullptr;
  }

  /// Executes a command line, which is modified
  bool processLine(char *line, Print &out) {
    Str cmd;
    Vector<Str> parameters;
    const char *error = parse(line, cmd, parameters);
    bool ok = false;
    if (error != nullptr) {
      out.println(error);
    } else if (cmd.isEmpty()) {
      return true;
    } else {
      const Command *command = findCommand(cmd);
      if (command != nullptr) {
        TINYSSH_LOGI("command: %s", command->cmd);
        ok = command->callback(cmd, parameters, out, this);
      } else {
        ok = processCommandUndefined(cmd, parameters, out);
      }
    }
    if (!ok && error_callback != nullptr) error_callback(cmd, parameters, out, this);
    return ok;
  }

  /// Handle undefined commands
  virtual bool processCommandUndefined(Str &cmd, Vector<Str> parameters, Print &out) {
    (void)parameters;
    out.print("Invalid command: '");
    out.print(cmd.c_str());
    out.println("' - type 'help' for a list of commands");
    return false;
  }

  /// help callback
  static bool cmd_help(Str &cmd, Vector<Str> parameters, Print &out, CommandServer *self) {
    (void)cmd;
    if (parameters.empty()) {
      out.println("Available commands:");
      for (const Command *c = self->first_; c != nullptr; c = c->next) {
        out.print(c->cmd);
        out.print("\t");
      }
      out.println();
      return true;
    }
    const Command *command = self->findCommand(parameters[0]);
    out.print(parameters[0].c_str());
    if (command == nullptr) {
      out.println(": Unknown command");
      return false;
    }
    if (*command->parameter_help == 0) {
      out.println(": No help available");
    } else {
      out.print(" ");
      out.println(command->parameter_help);
    }
    return true;
  }

 private:
  static bool isBlank(char c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n'; }

  static char *skipBlanks(char *p) {
    while (isBlank(*p)) p++;
    return p;
  }

  /** Splits the line in place. Returns an error text, or nullptr. */
  const char *parse(char *p, Str &cmd, Vector<Str> &parameters) const {
    p = skipBlanks(p);
    char *name = p;
    while (*p != 0 && !isBlank(*p) && *p != '(') p++;
    const bool function = *p == '(';
    if (*p != 0) *p++ = 0;
    cmd = Str(name);

    p = skipBlanks(p);
    if (function && *p == ')') return nullptr;
    while (function || *p != 0) {
      char *start = p;
      char *end;
      if (*p == '"' || *p == '\'') {
        const char quote = *p++;
        start = p;
        while (*p != 0 && *p != quote) p++;
        if (*p == 0) return "Error: quote is missing";
        end = p++;
        p = skipBlanks(p);
        if (function && *p != ',' && *p != ')') return "Error: ')' is missing";
      } else {
        while (*p != 0 && (function ? *p != ',' && *p != ')' : !isBlank(*p))) p++;
        end = p;
        while (function && end > start && isBlank(end[-1])) end--;
      }
      const char separator = *p;
      if (function && separator == 0) return "Error: ')' is missing";
      // After a quoted text p can be at the next parameter already, which must be kept
      if (function || isBlank(separator)) p++;
      *end = 0;
      if (!parameters.push_back(Str(start))) return "Error: too many parameters";
      if (function && separator == ')') return nullptr;
      p = skipBlanks(p);
    }
    return nullptr;
  }

  Command *first_ = nullptr;
};

}  // namespace tinyssh
