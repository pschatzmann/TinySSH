// The Arduino emulator declares main() without parameters, so it needs a file of its own.
int run(int argc, char **argv);

int main(int argc, char **argv) { return run(argc, argv); }
