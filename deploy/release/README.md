# Release key

`release.pub` is the ML-DSA-87 public key every build carries, the 2592
byte encoding in base64. Agents update only to a scav signed with its
private half, with the context `scav-release-v1`.

The key here is a development key. Replace `release.pub` with the real one
before the first release. The private key, a 32 byte seed, never goes in
the repository.
