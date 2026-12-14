#!/usr/bin/env python3
"""Fill the publish manifest's release notes from the metainfo.

    packaging/orchard/set-release-notes.py <version>

Reads the <release version="..."> entry for <version> from the Flatpak
metainfo, which docs/RELEASE_PROCESS.md already requires for every release,
and writes its text into the `notes` line of the Orchard publish manifest.
Fails if the entry is missing, so a release never ships with stale notes.
"""

import json
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

HERE = Path(__file__).resolve().parent
METAINFO = HERE.parent / "flatpak" / "money.scruple.wallet.metainfo.xml"
MANIFEST = HERE / "money.scruple.wallet.publish.toml"


def release_notes(version: str) -> str:
    root = ET.parse(METAINFO).getroot()
    for release in root.iter("release"):
        if release.get("version") == version:
            description = release.find("description")
            if description is None:
                break
            parts = []
            for element in description:
                # Paragraphs become lines; list items become "- " bullets.
                items = list(element) if element.tag in ("ul", "ol") else [element]
                prefix = "- " if element.tag in ("ul", "ol") else ""
                for item in items:
                    text = " ".join("".join(item.itertext()).split())
                    if text:
                        parts.append(prefix + text)
            if parts:
                return "\n".join(parts)
            break
    sys.exit(
        f"no <release version=\"{version}\"> with a description in {METAINFO.name}; "
        "add one as docs/RELEASE_PROCESS.md describes"
    )


def main() -> None:
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    version = sys.argv[1].removeprefix("v")
    notes = release_notes(version)
    lines = MANIFEST.read_text(encoding="utf-8").splitlines(keepends=True)
    replaced = 0
    for i, line in enumerate(lines):
        if line.startswith("notes = "):
            # A JSON string is a valid TOML basic string.
            lines[i] = f"notes = {json.dumps(notes, ensure_ascii=False)}\n"
            replaced += 1
    if replaced != 1:
        sys.exit(f"expected one `notes = ` line in {MANIFEST.name}, found {replaced}")
    MANIFEST.write_text("".join(lines), encoding="utf-8")
    print(f"Release notes for {version}:\n{notes}")


if __name__ == "__main__":
    main()
