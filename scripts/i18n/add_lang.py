#!/usr/bin/env python3

from __future__ import annotations

import argparse
import re
from pathlib import Path

from sync_lang import LANGUAGE_NAME_ID, UNTRANSLATED, parse_lang, render_lang


# As Qt names a locale: fr, pt_BR, zh_Hant, zh_Hant_TW.
LOCALE_RE = re.compile(r"^[a-z]{2,3}(_[A-Z][a-z]{3})?(_([A-Z]{2}|[0-9]{3}))?$")


def create_lang_file(repo_root: Path, locale: str, autonym: str) -> Path:
    i18n_dir = repo_root / "i18n"
    dst = i18n_dir / f"reckless_{locale}.lang"
    if dst.exists():
        raise FileExistsError(f"{dst} already exists")

    english = parse_lang(i18n_dir / "reckless_en.lang")
    entries = {msg_id: (values[1], UNTRANSLATED) for msg_id, values in english.items()}
    entries[LANGUAGE_NAME_ID] = (english[LANGUAGE_NAME_ID][1], autonym)
    dst.write_text(render_lang(entries), encoding="utf-8")
    return dst


def main() -> int:
    parser = argparse.ArgumentParser(description="Add a new i18n language boilerplate")
    parser.add_argument("locale", help="Locale code, e.g. fr, it, de, pt_BR")
    parser.add_argument("autonym", help="The language's own name, shown in the language selector")
    args = parser.parse_args()

    if LOCALE_RE.match(args.locale) is None:
        parser.error(f"'{args.locale}' is not a locale such as nl, pt_BR or zh_Hant")
    if not args.autonym.strip():
        parser.error("the autonym must not be empty")

    repo_root = Path(__file__).resolve().parent.parent.parent
    new_file = create_lang_file(repo_root, args.locale, args.autonym.strip())

    print(f"Created {new_file.relative_to(repo_root)}, every entry untranslated (NONE)")
    print("Run: just build-local")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
