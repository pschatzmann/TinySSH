# Security

TinySSH has not been audited. Do not expose a board to the internet: use it in a trusted
network or behind a VPN.

## Algorithms

There is one algorithm for each purpose. All are supported by OpenSSH 6.5 (2014) and later.

| Purpose | Algorithm |
|---------|-----------|
| Key exchange | `curve25519-sha256`, also under its old name `curve25519-sha256@libssh.org` |
| Host key and user keys | `ssh-ed25519` |
| Encryption and integrity | `chacha20-poly1305@openssh.com` |
| Protection against the Terrapin attack | strict key exchange of OpenSSH, if the peer supports it |

RSA and ECDSA keys, other ciphers and compression are not supported. The key exchange is not
protected against future quantum computers; recent versions of OpenSSH print a warning.

New keys are negotiated after 1 GB in one direction, or when the peer asks for it.

## Rules

- **Passwords** are encrypted during the transfer. The server keeps a plain SHA-256 hash in
  memory, which is no protection for a short password if somebody can read the memory or the
  firmware. Prefer public keys.
- **Host key of the server**: anybody who can read the flash memory can copy it.
- **Host key check of the client**: the client refuses unknown servers. With `setInsecure()`
  an attacker in the network can read the password and all data.
- **Random numbers**: without a random source nothing works, by intention. See
  [Platforms](platforms.md#random-numbers).
- **Commands** are executed with the text that the user enters. Check the parameters in your
  functions. All users can execute all commands; use `session.user()` to distinguish them.

## Limits

- A connection uses one of the `TINYSSH_MAX_SESSIONS` places before the login too, for up to
  60 seconds. Somebody in the network can therefore block the logins of others.
- There is no delay after a wrong password, only the limit of 6 attempts per connection.
- Port, X11 and agent forwarding, SFTP and SCP are not supported.
