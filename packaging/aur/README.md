# AUR packaging

`scruple/PKGBUILD` builds both the command-line node (`scruple`) and the
desktop wallet/miner (`scruple-gui`) from the upstream release tag and installs
them system-wide, together with the desktop entry, AppStream metadata and
icons.

The package name on the AUR is [`scruple`](https://aur.archlinux.org/packages/scruple).
It is a **source** package (it compiles from the `v<pkgver>` GitHub tarball), so
it is architecture `x86_64` only, matching upstream's release targets. The
existing `scruple-bin` package ships the prebuilt binaries instead; install one
or the other, not both.

## Why `options=('!lto')`

Arch's default `CFLAGS`/`CXXFLAGS`/`LDFLAGS` enable `-flto=auto`. The
`randomx-rs` and `ring` crates compile bundled C/C++ into static libraries, and
with LTO enabled the final Rust link fails with undefined symbols:

```
ld.lld: error: undefined symbol: randomx_calculate_hash
ld.lld: error: undefined symbol: ring_core_0_17_14__LIMBS_less_than
```

Disabling LTO for this package (`options=('!lto')`) avoids it.

## Building locally

From `packaging/aur/scruple`:

```bash
# Build and install the package (asks for sudo to install via pacman)
makepkg -si

# Only build, no install
makepkg -f
```

After a version bump, refresh the checksum field:

```bash
updpkgsums
```

## Package contents

| Path | Source |
|---|---|
| `/usr/bin/scruple` | `target/release/scruple` |
| `/usr/bin/scruple-gui` | `target/release/scruple-gui` |
| `/usr/share/applications/money.scruple.wallet.desktop` | `packaging/flatpak/` in the release tarball |
| `/usr/share/metainfo/money.scruple.wallet.metainfo.xml` | `packaging/flatpak/` in the release tarball (CLI hint patched in `prepare()`) |
| `/usr/share/icons/hicolor/*/apps/money.scruple.wallet.*` | rendered from `assets/scruple-icon.svg` |

The `.desktop` and `.metainfo.xml` files are taken from the `packaging/flatpak/`
directory shipped in the `v0.0.7` release tarball, so they track upstream
instead of drifting from a vendored copy. The only change is the
Flatpak-specific `flatpak run --command=scruple money.scruple.wallet` hint in
the AppStream metadata, which `prepare()` rewords to the native `scruple`
command.

The binaries only hard-link `glibc`/`gcc-libs`; the windowing and OpenGL
libraries (`libglvnd`, `wayland`, `libxkbcommon`, `libxcb`, `libX11`, …) are
`dlopen`ed at runtime by `winit`/`glutin`, so they are declared as `depends`
for the GUI to be usable.

## Publishing to the AUR

`makepkg --printsrcinfo` regenerates `.SRCINFO` from the `PKGBUILD`; the AUR
rejects pushes that are missing it or that disagree with the `PKGBUILD`.

```bash
# 1. Regenerate metadata after any PKGBUILD change
makepkg --printsrcinfo > .SRCINFO

# 2. Push PKGBUILD, .SRCINFO and the local packaging files to the AUR repo
git clone ssh://aur@aur.archlinux.org/scruple.git
cp PKGBUILD .SRCINFO money.scruple.wallet.desktop money.scruple.wallet.metainfo.xml scruple/
cd scruple
git add PKGBUILD .SRCINFO money.scruple.wallet.desktop money.scruple.wallet.metainfo.xml
git commit -m "scruple <pkgver>-<pkgrel>"
git push
```

Requires an AUR account with an SSH key registered. For a new release, bump
`pkgver`, reset `pkgrel=1`, run `updpkgsums`, regenerate `.SRCINFO`, and push.
