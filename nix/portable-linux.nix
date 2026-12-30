# Make the Linux build independent from Nix: the standard loader and no runpath into the
# store. Fails on what a supported distribution cannot run: a symbol newer than its glibc or
# libstdc++, or a library that has no Debian package in `libraries`.
{ pkgs, version, gui, libraries }:
let
  interpreter = "/lib64/ld-linux-x86-64.so.2";
  # Ubuntu 22.04, the oldest distribution qt_static 6.6.3 supports.
  maxGlibc = "2.35";
  maxGlibcxx = "3.4.30";
in
pkgs.runCommand "reckless-linux-${version}" {
  nativeBuildInputs = [ pkgs.patchelf pkgs.binutils ];
} ''
  cp -r ${gui} $out
  chmod -R u+w $out
  bin=$out/bin/reckless

  patchelf --set-interpreter ${interpreter} "$bin"
  patchelf --remove-rpath "$bin"

  symbols="$(objdump -T "$bin")"
  check_symbols() {
    local newest
    newest="$(grep -oE "\b$1_[0-9.]+" <<< "$symbols" | sort -uV | tail -n 1)"
    if [ "$(printf '%s\n' "$newest" "$1_$2" | sort -V | tail -n 1)" != "$1_$2" ]; then
      echo "reckless needs $newest, the newest allowed is $1_$2" >&2
      exit 1
    fi
  }
  check_symbols GLIBC ${maxGlibc}
  check_symbols GLIBCXX ${maxGlibcxx}

  needed="$(patchelf --print-needed "$bin")"
  for soname in $needed; do
    grep -qF "$soname " ${libraries} || missing="''${missing:-} $soname"
  done
  if [ -n "''${missing:-}" ]; then
    echo "libraries missing from contrib/release/debian/libraries:$missing" >&2
    exit 1
  fi

  mkdir -p $out/nix-support
  awk 'NR == FNR { needed[$1]; next } $1 in needed { $1 = ""; print substr($0, 2) }' \
    <(echo "$needed") ${libraries} \
    | LC_ALL=C sort -u | paste -sd, | sed 's/,/, /g' > $out/nix-support/debian-depends
''
