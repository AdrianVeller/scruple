# Release Process

Scruple releases follow cryptocurrency software engineering best practices: verifiable source tags, locked dependency trees, SHA-256 checksums, GitHub build provenance attestations, and maintainer signatures before publication.

---

## 1. Versioning Policy

Scruple follows [Semantic Versioning](https://semver.org/):

- `0.0.1` — Initial Mainnet launch release with frozen consensus rules (`SPEC.md` v1.0).
- `0.0.x` / `0.x.y` — Early mainnet releases (backward-compatible node, P2P, RPC, wallet, and GUI improvements and security fixes).
- `1.0.0+` — Mature client releases following SemVer (`MAJOR` breaking changes avoided by design; `MINOR` compatible enhancements; `PATCH` fixes).

Both workspace crates (`scruple` and `gui/Cargo.toml`'s `scruple-gui`) share the same version number in lockstep.

---

## 2. Pre-Release Checklist

Before tagging a release:

1. **Consensus & Spec Audit:** Confirm [`SPEC.md`](../SPEC.md), `src/params.rs`, and genesis hashes match the intended release. Verify no unintended consensus changes were introduced.
2. **Version Bump:** Update `version` in `Cargo.toml` and `gui/Cargo.toml`, and update `Cargo.lock` (`cargo check --workspace`).
3. **Changelog:** Move items from `[Unreleased]` in [`CHANGELOG.md`](../CHANGELOG.md) into a dated version section and update comparison links. Add a matching `<release>` entry to [`packaging/flatpak/money.scruple.wallet.metainfo.xml`](../packaging/flatpak/money.scruple.wallet.metainfo.xml), which Linux software centres show as the changelog, and which also becomes the release notes on [Orchard](../packaging/orchard/README.md) when the release is published.
4. **Full Verification:**
   ```bash
   cargo fmt --all -- --check
   cargo clippy --workspace --all-targets -- -D warnings
   cargo test --release --workspace
   cargo deny check
   cargo audit
   ```
5. **Clean Working Tree:** Verify `git status` is clean and CI on `master` is green.

---

## 3. Tagging & Automated Draft Release

Create a signed annotated Git tag (GPG or SSH signing key):

```bash
git tag -s v0.0.1 -m "Release v0.0.1"
git push origin master
git push origin v0.0.1
```

Pushing a `v*` tag triggers [`.github/workflows/release.yml`](../.github/workflows/release.yml), which:

1. Builds `scruple` and `scruple-gui` in `--release --locked` mode for supported target platforms.
2. Packages archives containing the binaries, `LICENSE`, `README.md`, and `SPEC.md`.
3. Generates `SHA256SUMS.txt` across all release archives.
4. Generates **GitHub Build Provenance Attestations** (`actions/attest-build-provenance`) cryptographically linking the binaries to the exact source commit and workflow run.
5. Creates a **draft** GitHub Release so maintainers can inspect, sign, and verify before making it public.

---

## 4. Maintainer Signing & Publication

Before publishing the draft release:

1. Download the release archives and `SHA256SUMS.txt` from the draft release.
2. Independently rebuild from the signed Git tag (`git checkout vX.Y.Z && cargo build --release --locked --workspace`) and verify binaries and checksums.
3. Sign `SHA256SUMS.txt` with your offline maintainer key (GPG detached ASCII-armored signature):
   ```bash
   gpg --armor --detach-sign --output SHA256SUMS.txt.asc SHA256SUMS.txt
   ```
4. Upload `SHA256SUMS.txt.asc` to the draft release, review the release notes, and click **Publish release**.

---

## 5. How Users Verify a Release

Users downloading prebuilt binaries should verify both the SHA-256 checksum and the build provenance attestation (and/or maintainer GPG signature):

```bash
# 1. Verify SHA-256 checksum
sha256sum --ignore-missing -c SHA256SUMS.txt

# 2. Verify GitHub Build Provenance Attestation (requires GitHub CLI `gh`)
gh attestation verify scruple-*.tar.gz --repo scruple-money/scruple

# 3. Verify maintainer GPG signature (when SHA256SUMS.txt.asc is present)
#    Expected fingerprint: 5D25 3CCE 56A9 C4D7 71F0 7181 017B 5EE0 BF31 899A
gpg --verify SHA256SUMS.txt.asc SHA256SUMS.txt
```
