#!/bin/bash
# Tests the TinySSH server with the OpenSSH client.
# Usage: openssh_client.sh path/to/interop_server
server=$1
dir=$(mktemp -d)
port=$((20000 + RANDOM % 10000))
failed=0
pid=
cleanup() {
  [ -n "$pid" ] && kill "$pid" 2>/dev/null
  rm -rf "$dir"
}
trap cleanup EXIT

check() {  # name expected actual
  if [ "$2" = "$3" ]; then echo "ok: $1"; else echo "FAILED: $1: expected '$2', got '$3'"; failed=1; fi
}

ssh-keygen -q -t ed25519 -N '' -f "$dir/host" && ssh-keygen -q -t ed25519 -N '' -f "$dir/user" &&
  ssh-keygen -q -t ed25519 -N '' -f "$dir/other" || exit 1
echo "[127.0.0.1]:$port $(cut -d' ' -f1,2 "$dir/host.pub")" > "$dir/known_hosts"
printf '#!/bin/sh\necho "$TEST_PASSWORD"\n' > "$dir/askpass"
chmod +x "$dir/askpass"

"$server" $port "$dir/host" "$dir/user.pub" > "$dir/server.log" 2>&1 &
pid=$!
sleep 1

# The configuration and the agent of the user are not used
run_ssh() {
  timeout 60 ssh -F none -p $port -o UserKnownHostsFile="$dir/known_hosts" -o GlobalKnownHostsFile=/dev/null \
    -o StrictHostKeyChecking=yes -o IdentityAgent=none -o IdentitiesOnly=yes -o ConnectTimeout=20 \
    -o LogLevel=ERROR "$@"
}
with_key() { run_ssh -i "$dir/user" -o BatchMode=yes "$@"; }
with_password() {
  export TEST_PASSWORD=$1
  shift
  SSH_ASKPASS="$dir/askpass" SSH_ASKPASS_REQUIRE=force run_ssh -o PubkeyAuthentication=no \
    -o NumberOfPasswordPrompts=1 "$@"
}

check "login with key" "pong a b" "$(with_key tester@127.0.0.1 'ping a b' </dev/null)"
with_key tester@127.0.0.1 fail </dev/null
check "exit status" 1 $?
check "login with password" "pong" "$(with_password secret tester@127.0.0.1 ping </dev/null)"
check "wrong password" "" "$(with_password wrong tester@127.0.0.1 ping </dev/null 2>/dev/null)"
check "unknown key" "" "$(run_ssh -i "$dir/other" -o BatchMode=yes tester@127.0.0.1 ping </dev/null 2>/dev/null)"
check "other user" "" "$(with_key root@127.0.0.1 ping </dev/null 2>/dev/null)"
check "shell without terminal" "pong 1 pong 2 " "$(printf 'ping 1\nping 2\n' | with_key -T tester@127.0.0.1 | tr '\n' ' ')"
shell=$(printf 'ping xy\r\004' | with_key -tt tester@127.0.0.1 | tr -d '\r')
case $shell in *"> ping xy"*"pong xy"*) echo "ok: shell with terminal" ;; *) echo "FAILED: shell with terminal: $shell"; failed=1 ;; esac
check "large output with new keys" 2000000 "$(with_key -o RekeyLimit=300K tester@127.0.0.1 'big 2000000' </dev/null | wc -c | tr -d ' ')"
check "large input with new keys" 1000000 "$(head -c 1000000 /dev/zero | with_key -o RekeyLimit=300K tester@127.0.0.1 count)"
check "other key exchange name" "pong" "$(with_key -o KexAlgorithms=curve25519-sha256@libssh.org tester@127.0.0.1 ping </dev/null)"
check "no common cipher" "" "$(with_key -c aes128-ctr tester@127.0.0.1 ping </dev/null 2>/dev/null)"
check "forwarding is refused" "" "$(echo hi | with_key -W localhost:1 tester@127.0.0.1 2>/dev/null)"
with_key tester@127.0.0.1 quit </dev/null
wait $pid
check "server ended" 0 $?
pid=
if [ $failed -ne 0 ]; then cat "$dir/server.log"; fi
exit $failed
