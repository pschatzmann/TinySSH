// Minimal test harness (no external dependencies).
#pragma once

#include <stdio.h>
#include <string>
#include <vector>

struct TestCase {
  const char *name;
  void (*fn)();
};
inline std::vector<TestCase> &testRegistry() {
  static std::vector<TestCase> r;
  return r;
}
inline int &testFailures() {
  static int f = 0;
  return f;
}
struct TestRegistrar {
  TestRegistrar(const char *name, void (*fn)()) { testRegistry().push_back({name, fn}); }
};

#define TEST(name)                              \
  static void name();                           \
  static TestRegistrar name##_reg(#name, name); \
  static void name()

#define CHECK(cond)                                                             \
  do {                                                                          \
    if (!(cond)) {                                                              \
      fprintf(stderr, "  CHECK failed: %s (%s:%d)\n", #cond, __FILE__, __LINE__); \
      testFailures()++;                                                         \
    }                                                                           \
  } while (0)
