// Test runner. Usage: tinyssh_tests [part of the test name]
#include <string.h>
#include "test_main.h"

int main(int argc, char **argv) {
  int ran = 0;
  for (auto &t : testRegistry()) {
    if (argc > 1 && strstr(t.name, argv[1]) == nullptr) continue;
    int before = testFailures();
    fprintf(stderr, "[ RUN  ] %s\n", t.name);
    t.fn();
    fprintf(stderr, "[ %s ] %s\n", testFailures() == before ? " OK " : "FAIL", t.name);
    ran++;
  }
  fprintf(stderr, "%d tests, %d failed checks\n", ran, testFailures());
  return testFailures() == 0 && ran > 0 ? 0 : 1;
}
