# Testing

The library can be built and tested on the desktop with CMake and the
[Arduino Emulator](https://github.com/pschatzmann/Arduino-Emulator), which is downloaded from
GitHub.

```bash
cmake -S . -B build
cmake --build build -j4
ctest --test-dir build -j4 --output-on-failure
```

TinyTLS is taken from the directory next to TinySSH if it exists, and from GitHub otherwise.
Another location can be defined with `-DFETCHCONTENT_SOURCE_DIR_TINYTLS=<path>` and
`-DFETCHCONTENT_SOURCE_DIR_ARDUINO_EMULATOR=<path>`.

| Test | Content |
|------|---------|
| `keys_`, `cipher_`, `buffer_` | key formats of OpenSSH, packet encryption, parsing |
| `commands_` | parsing and execution of command lines |
| `loopback_` | `TinySSHClient` with `TinySSHServer` in memory: logins, host keys, commands, shell, manipulated packets |
| `flow_` | large transfers in both directions with frequent new keys |
| `timeouts` | peers that disappear, and commands that take a long time |
| `fuzz_...` | modified data from hostile clients and servers, before and after the login |
| `openssh_client` | the client of OpenSSH with a `TinySSHServer` |
| `openssh_server` | `TinySSHClient` with an `sshd` that runs as the current user on a local port |

The last two tests need OpenSSH (`sudo apt install openssh-client openssh-server`). They use
temporary keys and do not touch your SSH configuration.

## Sanitizers

```bash
cmake -S . -B build-asan -DCMAKE_BUILD_TYPE=Debug \
  -DCMAKE_CXX_FLAGS="-O1 -fsanitize=address,undefined"
cmake --build build-asan -j4
ctest --test-dir build-asan -j4
```

## Examples on the desktop

The WiFi and Ethernet examples are built too, except for the file server: the SD card of the
emulator is the file system of your computer. The servers use port 2222:

```bash
build/examples/wifi-ssh-server
ssh -p 2222 admin@localhost      # password: change-me
```

## Use in another CMake project

```cmake
add_subdirectory(TinySSH)
target_link_libraries(my_program TinySSH::TinySSH arduino_emulator)
```
