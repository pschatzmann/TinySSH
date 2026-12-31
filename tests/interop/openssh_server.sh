#!/bin/bash
# Tests the TinySSH client with the OpenSSH server, which runs as the current user on a
# local port. Usage: openssh_server.sh path/to/interop_client path/to/sshd
client=$1
sshd=$2
dir=$(mktemp -d)
port=$((30000 + RANDOM % 10000))
pid=
cleanup() {
  [ -n "$pid" ] && kill "$pid" 2>/dev/null
  rm -rf "$dir"
}
trap cleanup EXIT

ssh-keygen -q -t ed25519 -N '' -f "$dir/host" && ssh-keygen -q -t ed25519 -N '' -f "$dir/user" || exit 1
cp "$dir/user.pub" "$dir/authorized_keys"
cat > "$dir/config" <<END
Port $port
ListenAddress 127.0.0.1
HostKey $dir/host
AuthorizedKeysFile $dir/authorized_keys
PidFile none
StrictModes no
UsePAM no
PasswordAuthentication yes
RekeyLimit 500K
Subsystem sftp internal-sftp
END
"$sshd" -D -e -f "$dir/config" > "$dir/sshd.log" 2>&1 &
pid=$!
sleep 1
mkdir "$dir/files"
timeout 90 "$client" $port "$(id -un)" "$dir/user" "$(ssh-keygen -lf "$dir/host.pub" | cut -d' ' -f2)" "$dir/files"
result=$?
[ $result -eq 0 ] || cat "$dir/sshd.log"
exit $result
