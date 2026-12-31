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

mkdir "$dir/files"
"$server" $port "$dir/host" "$dir/user.pub" "$dir/files" > "$dir/server.log" 2>&1 &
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

# SFTP server with sftp, scp and curl
options=(-F none -i "$dir/user" -o UserKnownHostsFile="$dir/known_hosts" -o GlobalKnownHostsFile=/dev/null
  -o StrictHostKeyChecking=yes -o IdentityAgent=none -o IdentitiesOnly=yes -o BatchMode=yes -o LogLevel=ERROR
  -P $port)
run_sftp() { timeout 60 sftp "${options[@]}" -b - "$@" tester@127.0.0.1 2>&1; }
run_scp() { timeout 60 scp -s "${options[@]}" "$@"; }
same() {  # name file file
  if cmp "$2" "$3"; then echo "ok: $1"; else echo "FAILED: $1"; failed=1; fi
}
head -c 3000000 /dev/urandom > "$dir/large"
head -c 1000000 "$dir/large" > "$dir/part"
echo small > "$dir/small file"
run_sftp > "$dir/log" <<END
mkdir sub
put "$dir/large" sub/large
get sub/large $dir/large2
put "$dir/small file" "/sub/small file"
rename "sub/small file" sub/renamed
chmod 600 sub/renamed
cd sub
pwd
ls -l
END
check "sftp" 0 $?
same "sftp upload" "$dir/large" "$dir/files/sub/large"
same "sftp download" "$dir/large" "$dir/large2"
same "sftp rename" "$dir/small file" "$dir/files/sub/renamed"
check "sftp pwd" "Remote working directory: /sub" "$(grep Remote "$dir/log")"
check "sftp ls" "3000000 large 6 renamed " "$(awk '$1 == "-rw-r--r--" {printf "%s %s ", $5, $9}' "$dir/log")"
cp "$dir/part" "$dir/files/resumed"
cp "$dir/part" "$dir/part2"
printf 'reput %s resumed\nreget sub/large %s\n' "$dir/large" "$dir/part2" | run_sftp > "$dir/log"
same "sftp resumed upload" "$dir/large" "$dir/files/resumed"
same "sftp resumed download" "$dir/large" "$dir/part2"
printf 'rm sub/renamed\nrm sub/large\nrmdir sub\n' | run_sftp > "$dir/log"
check "sftp remove" "resumed" "$(ls "$dir/files")"
echo "get ../../small" | run_sftp > "$dir/log"
check "sftp missing file" 1 $?

mkdir -p "$dir/tree/a/b"
for i in $(seq 60); do echo $i > "$dir/tree/a/file$i"; done
cp "$dir/large" "$dir/tree/a/b/"
run_scp -rp -o RekeyLimit=300K "$dir/tree" tester@127.0.0.1:/ && run_scp -r -o RekeyLimit=300K tester@127.0.0.1:/tree "$dir/tree2"
check "scp" 0 $?
check "scp directories with new keys" "" "$(diff -r "$dir/tree" "$dir/tree2" 2>&1; diff -r "$dir/tree" "$dir/files/tree" 2>&1)"

run_scp tester@127.0.0.1:/resumed "$dir/large3" &
transfer=$!
check "command during a transfer" "pong" "$(with_key tester@127.0.0.1 ping </dev/null)"
wait $transfer
same "transfer with a command" "$dir/large" "$dir/large3"

if curl --version 2>/dev/null | grep -q "^Protocols:.* sftp"; then
  run_curl() {
    HOME="$dir" timeout 60 curl -sS -k --user tester: --key "$dir/user" --pubkey "$dir/user.pub" "$@"
  }
  run_curl -T "$dir/large" "sftp://127.0.0.1:$port/curl"
  check "curl upload" 0 $?
  same "curl uploaded file" "$dir/large" "$dir/files/curl"
  run_curl -o "$dir/large4" "sftp://127.0.0.1:$port/curl"
  same "curl download" "$dir/large" "$dir/large4"
  check "curl list" "curl resumed tree " "$(run_curl -l "sftp://127.0.0.1:$port/" | grep -v '^\.' | sort | tr '\n' ' ')"
else
  echo "skipped: curl without sftp"
fi
with_key tester@127.0.0.1 quit </dev/null
wait $pid
check "server ended" 0 $?
pid=
if [ $failed -ne 0 ]; then cat "$dir/server.log"; fi
exit $failed
