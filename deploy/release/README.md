# Release key

`release.pub` is the ML-DSA-87 public key every build carries, the 2592
byte encoding in base64. Agents update only to a scav signed with its
private half, with the context `scav-release-v1`.

This is the real key, made once on 2026-12-14. A new pair means every agent needs a scav built with the new key before it can update again.

```
go run ./deploy/release/sign.go -genkey
```

prints the 32 byte seed in base64 and writes `deploy/release/release.pub`.
Commit `release.pub`. Store the seed as the secret `SCAV_RELEASE_KEY` and
nowhere else. Make it a secret of a GitHub environment named `release`, not
of the repository. Restrict that environment to `v*` tags and add required
reviewers, so only a reviewed tag can read the seed. The private key never goes in the
repository.

## Signing

```
SCAV_RELEASE_KEY=<seed> go run ./deploy/release/sign.go <file>
```

writes `<file>.sig`, the raw signature in base64.

## Releasing

Push a tag `vMAJOR.MINOR.PATCH`, digits only. There are no prerelease
tags. Agents and `scav update` only move between versions of that form,
and a binary of any other version, a dev build included, is never updated.
The `release` workflow fails at once on another tag or when the secret is
missing.
Otherwise it builds `scav` and `scav-server` with the tag as their version.
Only the signing steps see the seed. It signs both, checks both signatures
against `release.pub` as an agent does, and uploads them with their `.sig`
files and `SHA256SUMS` to the GitHub release. A seed that does not match
`release.pub` fails the job before upload. `just release <version>` does the build
locally. With `SCAV_RELEASE_KEY` set it signs scav and checks the signature
against `release.pub`, so the server carries a scav agents accept. Without it the server is an unsigned dev build.

Builds never use `-trimpath`. Go then leaves `-ldflags` out of the build
info, and agents read a binary's version from there.
