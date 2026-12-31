# Usage

## Server

```cpp
EthernetServer eth(22);
TinySSHServer<EthernetServer, EthernetClient> server(eth);
```

Define at least one login before you call `begin()`: it returns false otherwise.

### Logins

| Method | Description |
|--------|-------------|
| `addUser(user, password)` | Adds a user with a password. Only a hash is kept in memory |
| `addAuthorizedKey(user, "ssh-ed25519 AAAA...")` | Adds a public key, i.e. the content of `~/.ssh/id_ed25519.pub` |
| `setPasswordCallback(callback)` | Asks your function about users that were not added with `addUser()` |

Only keys of the type `ed25519` are supported. Create one with `ssh-keygen -t ed25519`.

### Host key

The host key identifies the server. Without a stored key, `begin()` creates a new one at each
start, and the SSH clients then report a changed host. Store the 32 bytes of the key:

```cpp
uint8_t seed[32];
server.createHostKey(seed);   // first start: store the result
server.setHostKey(seed);      // later starts: use the stored bytes
```

The example [esp32-ssh-hostkey](../examples/esp32-ssh-hostkey/esp32-ssh-hostkey.ino) does
this with the `Preferences` of the ESP32. `setHostKeyText()` accepts the text of a key file
that was created with `ssh-keygen -t ed25519 -N ''`. `hostKeyFingerprint()` returns the
fingerprint that `ssh` displays at the first connection.

### Commands

A command is a function that is registered with `addCommand(name, function, help)`:

```cpp
bool led(tinyssh::Str& cmd, tinyssh::Vector<tinyssh::Str> parameters, Print& out,
         tinyssh::CommandServer* self) {
  if (parameters.size() != 1) {
    out.println("parameter on or off is missing");
    return false;                     // the command has failed
  }
  digitalWrite(LED_BUILTIN, parameters[0] == "on" ? HIGH : LOW);
  return true;
}

server.addCommand("led", led, "(on|off): switches the LED");
```

The parameters are separated by blanks, `cp a.txt b.txt`, or written like a function call,
`cp(a.txt, b.txt)`. Use single or double quotes for texts with blanks: `echo 'hello world'`.
The parameters are only valid until the function returns. `help`, `bye` and `exit` are
predefined.

`setReference()` stores a pointer that a command gets with `self->getReference()`.
`setErrorCallback()` defines a function that is called when a command has failed.

- `ssh user@host` opens a shell with a prompt. Backspace, Ctrl-C and Ctrl-D work; there is no
  command history.
- `ssh user@host command` executes one command. The exit status is 0 if the function returned
  true, and 1 otherwise.
- `echo command | ssh user@host` executes the lines of the input.

The output is collected and sent when the command ends or the buffer is full. A slow command
can call `flush()`. The `Print` object is an `SSHServerSession`, which provides more:

```cpp
auto& session = static_cast<tinyssh::SSHServerSession&>(out);
session.user();       // who has logged in
session.read();       // input of the user
session.flush();      // send the output now
```

`processCommand()` must be called regularly. A command blocks all other connections until it
returns. A new connection also takes time for the key exchange, during which `loop()` is
blocked: the `CryptoBenchmark` example of TinyTLS measures the main part of it.

## Client

`TinySSHClient` works with every network client:

```cpp
WiFiClient wifi;
TinySSHClient client(wifi);
```

### Host key of the server

The connection is refused unless you define how to check the server:

| Method | Description |
|--------|-------------|
| `setHostKey("SHA256:...")` | Accepts the key with this fingerprint |
| `setHostKey("ssh-ed25519 AAAA...")` | Accepts this public key |
| `setHostKeyCallback(callback)` | Your function gets the fingerprint and returns true to accept it |
| `setInsecure()` | Accepts every server. Only for tests: the password could go to an attacker |

Get the fingerprint on the server with
`ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`. After a refused connection
`hostKeyFingerprint()` returns the fingerprint that the server has sent.

### Login

```cpp
client.connect(host, 22, "user", "password");

client.setPrivateKey(seed);          // 32 bytes from createPrivateKey(), or
client.setPrivateKeyText(key_file);  // text of an OpenSSH key without passphrase
client.connect(host, 22, "user");
```

`createPrivateKey()` creates a key. Add the text returned by `publicKey()` to the file
`~/.ssh/authorized_keys` on the server.

### Commands

`execute(command, out)` prints the output and returns the exit status, or -1 after an error.
If the server disappears without closing the connection, this is noticed after about 4 minutes, see
`TINYSSH_KEEPALIVE_MS`. A command can have up to `TINYSSH_MAX_DATA_SIZE` - 9 characters.

`execute(command)` and `shell()` only start the command. The object can then be used like any
Arduino `Client`: read the output, and write the input.

```cpp
if (client.execute("sort")) {
  client.println("pear");
  client.println("apple");
  client.sendEof();                 // the end of the input
  while (client.connected()) {      // false after the output was read
    if (client.available() > 0) Serial.write((uint8_t)client.read());
  }
}
```

Written data is collected and sent with the next `flush()`, `available()` or `read()`. Error
output of the command is part of the output. More commands can follow on the same connection
while `loggedIn()` is true.

If you write a lot of data, read the output in between: a command stops reading its input
when nobody takes its output.

After a failure `errorText()` describes the problem and `lastError()` returns its code.

## Logging

```cpp
TinySSHLogger.begin(Serial, TinySSHLogLevel::Info);
```

The names of executed commands are logged with the level `Info`, but not their parameters.

## Settings

Define these macros before you include the library. The complete list is in
[TinySSHConfig.h](../src/TinySSHConfig.h).

| Macro | Default | Description |
|-------|---------|-------------|
| `TINYSSH_MAX_SESSIONS` | 2 | Connections of a server at the same time |
| `TINYSSH_MAX_USERS` | 4 | Users with a password |
| `TINYSSH_MAX_AUTHORIZED_KEYS` | 4 | Public keys |
| `TINYSSH_MAX_PACKET_SIZE` | 4096 | Largest received packet |
| `TINYSSH_WINDOW_SIZE` | 2048 | Receive buffer of a command or shell |
| `TINYSSH_MAX_DATA_SIZE` | 1024 | Send buffer of a command or shell |
| `TINYSSH_MAX_INPUT_BUFFER_SIZE` | 256 | Longest command line, see also `setMaxInputBufferSize()` |
| `TINYSSH_MAX_PARAMETERS` | 16 | Parameters of a command |
| `TINYSSH_LOGIN_TIMEOUT_MS` | 60000 | Time to complete a login |
| `TINYSSH_MAX_AUTH_TRIES` | 6 | Failed logins before the connection is closed |
| `TINYSSH_KEEPALIVE_MS` | 60000 | Interval in ms in which a silent client or server is checked. The connection is closed after 3 checks without answer |

## Sketches for the TinyTelnetServer

The methods and the parameters of the commands are the same, so only the names change:

| TinyTelnetServer | TinySSH |
|------------------|---------|
| `TinyTelnetServer` | `TinySSHServer` |
| `telnet::Str`, `telnet::Vector` | `tinyssh::Str`, `tinyssh::Vector` |
| `TinySerialServer*` | `tinyssh::CommandServer*` |

The predefined command classes of the TinyTelnetServer (`SDFileCommands`, `KARadioCommands`)
are not part of the library. The example
[wifi-ssh-fileserver](../examples/wifi-ssh-fileserver/wifi-ssh-fileserver.ino) contains file
commands for the SD card of an ESP32, including the upload and download of files.
