# Release key

`release.pub` is the ML-DSA-87 public key every build carries, the 2592
byte encoding in base64. Agents update only to a scav signed with its
private half, with the context `scav-release-v1`.

The key here is a development key. The owner makes the real pair once.

```
go run ./deploy/release/sign.go -genkey
```

prints the 32 byte seed in base64 and writes `deploy/release/release.pub`.
Commit `release.pub`. Store the seed as the repository secret
`SCAV_RELEASE_KEY` and nowhere else. The private key never goes in the
repository.

## Signing

```
SCAV_RELEASE_KEY=<seed> go run ./deploy/release/sign.go <file>
```

writes `<file>.sig`, the raw signature in base64.

## Releasing

Push a tag `v*`. The `release` workflow fails at once when the secret is
missing. Otherwise it builds `scav` and `scav-server` with the tag as their
version, signs both and uploads them with their `.sig` files and
`SHA256SUMS` to the GitHub release. `just release <version>` does the build
locally. With `SCAV_RELEASE_KEY` set it signs scav, so the server carries
a scav agents accept. Without it the server is an unsigned dev build.

Builds never use `-trimpath`. Go then leaves `-ldflags` out of the build
info, and agents read a binary's version from there.
