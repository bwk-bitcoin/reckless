#!/usr/bin/env python3

from __future__ import annotations

import argparse
import subprocess
import sys
from pathlib import Path


SOURCE_LANGUAGE = "en"


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate all i18n TS catalogs from LANG files")
    parser.add_argument("--lang-dir", default="i18n")
    parser.add_argument("--out-dir", required=True)
    args = parser.parse_args()

    repo_root = Path(__file__).resolve().parent.parent.parent
    lang_dir = (repo_root / args.lang_dir).resolve()
    out_dir = Path(args.out_dir).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    script_path = repo_root / "scripts" / "i18n" / "catalog.py"
    sync_script = repo_root / "scripts" / "i18n" / "sync_lang.py"

    subprocess.run([
        sys.executable,
        str(sync_script),
        "--lang-dir",
        str(lang_dir),
    ], check=True)

    for lang_path in sorted(lang_dir.glob("reckless_*.lang")):
        locale = lang_path.stem.removeprefix("reckless_")
        cmd = [
            sys.executable,
            str(script_path),
            "to-ts",
            "--lang-file",
            str(lang_path),
            "--ts-file",
            str(out_dir / f"{lang_path.stem}.ts"),
            "--language",
            "en_US" if locale == SOURCE_LANGUAGE else locale,
            "--source-language",
            SOURCE_LANGUAGE,
        ]
        subprocess.run(cmd, check=True)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
