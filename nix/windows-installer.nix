# Wrap the cross-compiled Windows executable into an NSIS installer (docs/RELEASE.md).
# The files are touched to a fixed date, the only one makensis records.
{ pkgs, version, exe, icon, license, readme, script }:

pkgs.runCommand "reckless-windows-setup-${version}" {
  nativeBuildInputs = [ pkgs.nsis pkgs._7zz ];
  SOURCE_DATE_EPOCH = 1;
} ''
  mkdir stage
  cp ${exe} stage/reckless.exe
  cp ${license} stage/LICENSE
  cp ${readme} stage/README.md
  cp ${icon} stage/reckless.ico
  chmod u+w stage/*
  touch --date="@$SOURCE_DATE_EPOCH" stage/*

  makensis -V2 -WX -NOCD \
    -DVERSION="${version}" \
    -DSTAGE_DIR="$PWD/stage" \
    -DOUT_FILE="$PWD/reckless-setup.exe" \
    ${script}

  7zz x -ocheck reckless-setup.exe > /dev/null
  cmp check/reckless.exe stage/reckless.exe

  install -D -m 0644 reckless-setup.exe $out/reckless-setup.exe
''
