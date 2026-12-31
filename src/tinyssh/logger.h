/**
 * @file logger.h
 * Logger of the TinySSH library.
 */
#pragma once

#include <Arduino.h>
#include <stdarg.h>
#include <stdio.h>
#include "../TinySSHConfig.h"

/// Log levels of the TinySSHLogger
enum class TinySSHLogLevel { Debug, Info, Warning, Error };

namespace tinyssh {

/**
 * @brief Logger of the library. Use the global object TinySSHLogger.
 *
 * Nothing is logged before begin() is called. Passwords and keys are never logged.
 */
class SSHLogger {
 public:
  /// Defines the output and the lowest level that is printed
  bool begin(Print &print, TinySSHLogLevel level = TinySSHLogLevel::Warning) {
    p_print_ = &print;
    level_ = level;
    return true;
  }

  /// Stops the logging
  void end() { p_print_ = nullptr; }

  /// Prints a message with printf formatting
  void log(TinySSHLogLevel level, const char *fmt, ...) {
    if (p_print_ == nullptr || level < level_) return;
    static const char *const names[] = {"DEBUG", "INFO", "WARN", "ERROR"};
    char msg[TINYSSH_MAX_LOG_MSG_SIZE];
    va_list args;
    va_start(args, fmt);
    vsnprintf(msg, sizeof(msg), fmt, args);
    va_end(args);
    // Text from the peer must not control the terminal that shows the log
    for (char *p = msg; *p != 0; p++) {
      if ((unsigned char)*p < 32 || *p == 127) *p = '?';
    }
    p_print_->print(names[(int)level]);
    p_print_->print(" [TinySSH]: ");
    p_print_->println(msg);
  }

  /// The logger shared by all source files
  static SSHLogger &instance() {
    static SSHLogger logger;
    return logger;
  }

 private:
  Print *p_print_ = nullptr;
  TinySSHLogLevel level_ = TinySSHLogLevel::Warning;
};

}  // namespace tinyssh

/// Global logger: TinySSHLogger.begin(Serial, TinySSHLogLevel::Info);
static tinyssh::SSHLogger &TinySSHLogger = tinyssh::SSHLogger::instance();

/// Logs a debug message with the syntax of printf
#define TINYSSH_LOGD(...) TinySSHLogger.log(TinySSHLogLevel::Debug, __VA_ARGS__)
/// Logs an information with the syntax of printf
#define TINYSSH_LOGI(...) TinySSHLogger.log(TinySSHLogLevel::Info, __VA_ARGS__)
/// Logs a warning with the syntax of printf
#define TINYSSH_LOGW(...) TinySSHLogger.log(TinySSHLogLevel::Warning, __VA_ARGS__)
/// Logs an error with the syntax of printf
#define TINYSSH_LOGE(...) TinySSHLogger.log(TinySSHLogLevel::Error, __VA_ARGS__)
