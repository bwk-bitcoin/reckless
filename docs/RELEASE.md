# Release

The release assets are built with Nix and packaged as Liana's are. `VERSION` below is the tag
without its `v`.

| Asset | Content |
|---|---|
| `reckless-VERSION-x86_64-linux-gnu.tar.gz` | the Linux binary, its menu entry and icons |
| `reckless-VERSION-1_amd64.deb` | the Linux binary, its menu entry and icons |
| `reckless-VERSION-setup-noncodesigned.exe` | the Windows installer |
| `reckless-VERSION-setup.exe` | the same installer, codesigned |
| `reckless-VERSION-setup.exe.pem` | its detached signature |
| `reckless-VERSION-macos-noncodesigned.dmg` | the macOS app, for Intel and Apple Silicon |
| `reckless-VERSION-macos.dmg` | the same app, codesigned and notarized |
| `reckless-VERSION-shasums.txt` | the hashes of all of them, and its `.asc` GPG signature |

## Steps

1. Set the version in `reckless/Cargo.toml`, `reckless/Cargo.lock` and `CMakeLists.txt`.
2. Tag the commit `vA.B.C` (`vA.B.C-rc1` for a release candidate) and push the tag.
3. Build the assets into `release_assets/`:
   ```
   just build-all
   ```
   It runs `contrib/release/release.sh`.
4. Codesign, each step only if you have its certificate:
   ```
   ./contrib/release/sign.sh rcodesign <cert_path> <key_path> <apikey_json_path>
   ./contrib/release/sign.sh osslsigncode
   ```
5. Sign the hashes, last: the codesigning steps add theirs to the file.
   ```
   ./contrib/release/sign.sh gpg
   ```
6. Create the GitHub release for the tag with the content of `release_assets/`.

The scripts enter the `release` dev shell by themselves. macOS needs the Xcode 12.2 SDK in the
Nix store, see the README of [qt_static](https://github.com/pythcoiner/qt_static/tree/6.6.3).

## Plugin interface

A plugin runs only on the plugin interface version it was built for, the one in
`RECKLESS_IPlugin_IID` (`src/interfaces/module.h`). Once the first release is out, every change
to `src/interfaces/` gets a new version: two releases with the same one must have the same
interface, or a plugin could crash Reckless. Plugins are then built again and added to the
plugin repo, which keeps their versions for the earlier releases.

## Linux

`just install` builds the same package and installs it. On Arch, that is
`contrib/release/arch/PKGBUILD` over the archive. On NixOS it installs the flake package
`reckless-nixos`, which keeps the Nix store paths the release binary has not.

The binary runs on x86_64 distributions with glibc 2.35 or newer (Ubuntu 22.04, Debian 12,
Fedora 36), what qt_static 6.6.3 supports. The Linux build uses the nixpkgs qt_static pins
(`nixpkgs-linux` in `flake.nix`) for that, with GCC 12. A plugin that must load on these
distributions has to be built the same way.

`nix/portable-linux.nix` removes the Nix store paths from the binary. It fails when the binary
needs a newer glibc or libstdc++, or a library missing from `contrib/release/debian/libraries`,
the table the dependencies of the `.deb` are made from. A library added there needs its Arch
package in the `PKGBUILD`.

## Windows

`contrib/release/windows/installer.nsi` installs Reckless under `C:\Program Files\Reckless`
with a Start Menu shortcut, replaces an older version and refuses to replace a newer one. The
uninstaller keeps `%APPDATA%\Reckless` unless the user chooses to delete it. `/S` makes both
silent.

`sign.sh osslsigncode` takes the key from a Certum smart card. For it, download proCertum
CardManager for Linux from https://support.certum.eu/en/?p=6595 and add it to the Nix store:

```
nix-store --add-fixed sha256 proCertumCardManager-2.2.15-x86_64-ubuntu.bin
```

It also accepts `<cert_path> <key_path>` as PEM files. To check that the codesigned installer is
the one you built plus a signature:

```
./contrib/release/windows/attach-signature.sh <noncodesigned.exe> <setup.exe.pem> <out.exe>
```

## macOS

`sign.sh rcodesign` signs and notarizes the app, then the disk image made from it. It needs a
Developer ID Application certificate and an App Store Connect API key, encoded with
`rcodesign encode-app-store-connect-api-key`. `contrib/release/macos/entitlements.plist` lets the
signed app use the camera and load plugins, which are not signed with its certificate.
