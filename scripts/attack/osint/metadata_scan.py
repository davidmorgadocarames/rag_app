#!/usr/bin/env python3
"""scripts/attack/osint/metadata_scan.py [repo_root] -- T22.0.5: metadata scan of every
git-TRACKED image/document file (a file that never reached a commit cannot leak via this
repo's public history, so untracked/ignored files are out of scope here on purpose).

Extracts whatever metadata a committed image or document carries (EXIF GPS/camera data on
images, author/producer/creation-tool on PDFs) -- the kind of thing OSINT uses to fingerprint
who produced a file and with what tool. Pure stdlib + whatever is ALREADY an app dependency
(pymupdf/fitz for PDFs, already in backend/requirements.txt for the RAG pipeline); Pillow is
OPTIONAL (not an app dependency) and only used if already importable -- never installed by
this script (F65: a one-off devtool script must not reach into a shared venv to add a
package). If this repository later adds image/document assets without Pillow installed
anywhere on the machine, image EXIF extraction degrades to a clearly-labelled
"no extractor available" finding rather than silently skipping the file.

Run directly: `python3 scripts/attack/osint/metadata_scan.py [repo_root]`.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

IMAGE_EXTS = {".png", ".jpg", ".jpeg", ".gif", ".tiff", ".tif", ".bmp", ".webp", ".ico", ".avif", ".heic"}
DOC_EXTS = {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx"}
# .svg deliberately excluded: it is XML text, already covered by the secrets/text scan;
# "metadata" for it would just be re-reading its own visible markup.


def tracked_files(repo_root: Path) -> list[str]:
    out = subprocess.run(
        ["git", "ls-files"], cwd=repo_root, capture_output=True, text=True, check=True
    ).stdout
    return [line for line in out.splitlines() if line]


def extract_pdf_metadata(path: Path) -> dict:
    try:
        import fitz  # pymupdf -- already an app dependency (backend/requirements.txt)
    except ImportError:
        return {"extractor": "none", "note": "pymupdf not importable in this interpreter"}
    try:
        with fitz.open(path) as doc:
            return {"extractor": "pymupdf", "metadata": dict(doc.metadata or {})}
    except Exception as exc:  # noqa: BLE001 -- one bad/corrupt file must never abort the scan
        return {"extractor": "pymupdf", "error": str(exc)}


def extract_image_metadata(path: Path) -> dict:
    try:
        from PIL import Image
        from PIL.ExifTags import TAGS
    except ImportError:
        return {"extractor": "none", "note": "Pillow not importable in this interpreter"}
    try:
        with Image.open(path) as img:
            exif = img.getexif()
            tags = {TAGS.get(tag_id, tag_id): str(value) for tag_id, value in exif.items()}
            return {"extractor": "pillow", "metadata": tags}
    except Exception as exc:  # noqa: BLE001 -- one bad/corrupt file must never abort the scan
        return {"extractor": "pillow", "error": str(exc)}


def scan(repo_root: Path) -> dict:
    findings = []
    for rel in tracked_files(repo_root):
        suffix = Path(rel).suffix.lower()
        if suffix in DOC_EXTS and suffix == ".pdf":
            findings.append({"file": rel, **extract_pdf_metadata(repo_root / rel)})
        elif suffix in DOC_EXTS:
            findings.append({"file": rel, "extractor": "none", "note": f"no extractor for {suffix}"})
        elif suffix in IMAGE_EXTS:
            findings.append({"file": rel, **extract_image_metadata(repo_root / rel)})
    return {"files_scanned": len(findings), "findings": findings}


def main() -> int:
    repo_root = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).resolve().parents[3]
    result = scan(repo_root)
    print(json.dumps(result, indent=2, default=str))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
