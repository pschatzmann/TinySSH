// Tests of the packet encryption and of the key formats. The key was created with ssh-keygen
// for these tests only.
#include <Arduino.h>
#include "TinySSH.h"
#include "test_main.h"

using namespace tinyssh;

static const char private_text[] =
    "-----BEGIN OPENSSH PRIVATE KEY-----\n"
    "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW\n"
    "QyNTUxOQAAACBvuk36j8QM/bAxVsbhrZUQV8KecrMZIisuaQwcG7nplAAAAJD/l311/5d9\n"
    "dQAAAAtzc2gtZWQyNTUxOQAAACBvuk36j8QM/bAxVsbhrZUQV8KecrMZIisuaQwcG7nplA\n"
    "AAAEChroUguktSwvvlZSBm/BE3713Kv0U6Qy9f8KlLaQyttm+6TfqPxAz9sDFWxuGtlRBX\n"
    "wp5ysxkiKy5pDBwbuemUAAAADHRlc3RAdGlueXNzaAE=\n"
    "-----END OPENSSH PRIVATE KEY-----\n";
static const char public_text[] = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIG+6TfqPxAz9sDFWxuGtlRBXwp5ysxkiKy5pDBwbuemU";
static const char fingerprint[] = "SHA256:Z3EwAqQjD7srZuAHZerkkmcSbVLU73ugcbUHF4n5myg";

TEST(keys_openssh_formats) {
  uint8_t seed[32], pub[32], parsed[32];
  CHECK(KeyFormat::fromPrivateText(private_text, seed));
  tinytls::Ed25519 key;
  key.setKey(seed);
  CHECK(key.publicKey(pub));
  char text[KeyFormat::PublicTextSize], print[KeyFormat::FingerprintSize];
  KeyFormat::toText(pub, text);
  CHECK(std::string(text) == public_text);
  KeyFormat::fingerprint(pub, print);
  CHECK(std::string(print) == fingerprint);
  CHECK(KeyFormat::fromText((std::string(public_text) + " me@home\n").c_str(), parsed));
  CHECK(memcmp(pub, parsed, 32) == 0);
}

TEST(keys_invalid_input) {
  uint8_t out[32];
  CHECK(!KeyFormat::fromText(nullptr, out));
  CHECK(!KeyFormat::fromText("", out));
  CHECK(!KeyFormat::fromText("ssh-rsa AAAAB3NzaC1yc2E", out));
  CHECK(!KeyFormat::fromText("ssh-ed25519 AAAA", out));
  CHECK(!KeyFormat::fromPrivateText(nullptr, out));
  CHECK(!KeyFormat::fromPrivateText(public_text, out));
  // every shortened text must be refused without reading outside of it
  std::string text(private_text);
  size_t end = text.find("-----END");
  for (size_t n = 0; n < end - 40; n++) CHECK(!KeyFormat::fromPrivateText(text.substr(0, n).c_str(), out));
  std::string pub(public_text);
  for (size_t n = 0; n < pub.size(); n++) CHECK(!KeyFormat::fromText(pub.substr(0, n).c_str(), out));
}

TEST(keys_base64) {
  static const char *const expected[] = {"", "Zg==", "Zm8=", "Zm9v", "Zm9vYg==", "Zm9vYmE=", "Zm9vYmFy"};
  for (size_t n = 0; n <= 6; n++) {
    char text[16];
    uint8_t back[8];
    size_t len = 0;
    Base64Codec::encode((const uint8_t *)"foobar", n, text);
    CHECK(std::string(text) == expected[n]);
    CHECK(Base64Codec::decode(text, back, sizeof(back), len, true) && len == n && memcmp(back, "foobar", n) == 0);
  }
}

TEST(cipher_detects_changes) {
  uint8_t key[64], packet[4 + 24 + 16], copy[sizeof(packet)];
  for (int i = 0; i < 64; i++) key[i] = (uint8_t)(i * 7);
  PacketCipher tx, rx;
  tx.setKey(key);
  rx.setKey(key);
  memset(packet, 0x55, sizeof(packet));
  writeU32(packet, 24);
  tx.seal(5, packet, 24);
  CHECK(rx.length(5, packet) == 24);
  for (size_t i = 0; i < sizeof(packet); i++) {
    memcpy(copy, packet, sizeof(packet));
    copy[i] ^= 1;
    CHECK(!rx.open(5, copy, 24));
  }
  memcpy(copy, packet, sizeof(packet));
  CHECK(!rx.open(6, copy, 24));  // wrong sequence number
  CHECK(rx.open(5, copy, 24));
  for (int i = 0; i < 24; i++) CHECK(copy[4 + i] == 0x55);
}

TEST(buffer_reader_limits) {
  const uint8_t data[] = {0, 0, 0, 5, 'a', 'b', 'c'};
  PacketReader r(data, sizeof(data));
  CHECK(r.string().len == 0);  // longer than the data
  CHECK(!r.ok());
  CHECK(r.u32() == 0);
  const uint8_t huge[] = {0xFF, 0xFF, 0xFF, 0xFF, 1};
  PacketReader h(huge, sizeof(huge));
  CHECK(h.string().len == 0 && !h.ok());
  Bytes list = {(const uint8_t *)"aa,bbb,c", 8};
  CHECK(list.listContains("bbb") && list.listContains("aa") && list.listContains("c"));
  CHECK(!list.listContains("bb") && !list.listContains("") && list.listStartsWith("aa") && !list.listStartsWith("a"));
}
