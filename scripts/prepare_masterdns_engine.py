#!/usr/bin/env python3
"""Prepare/verify the vendored MasterDNS engine in third_party/masterdnsvpn-go.

MasterDnsVPN upstream is not a library; the embedded-server API comes
from patches/masterdns-acbf1c61f907-embedded.patch (carried from
WhiteDNS, Apache-2.0 panel; patch itself modifies MIT-licensed
MasterDnsVPN) applied to pinned upstream commit acbf1c61f907.

The patched tree is vendored so `go build` works offline and on every
release arch with no prepare step. This script regenerates it from
upstream + patch, or with --check verifies the vendored files against
the hash manifest in patches/masterdns-engine.json (no network).

Usage:
    scripts/prepare_masterdns_engine.py           # regenerate (network)
    scripts/prepare_masterdns_engine.py --check   # verify vendored tree
"""

import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MANIFEST = ROOT / "patches" / "masterdns-engine.json"
VENDOR = ROOT / "third_party" / "masterdnsvpn-go"
UPSTREAM = "https://github.com/masterking32/MasterDnsVPN"
# Only the module source needed to build masterdnsvpn-go/server is
# vendored; docs/assets/cmd stay upstream.
VENDORED_PREFIXES = ("internal/", "server/")
VENDORED_FILES = ("LICENSE", "go.mod", "go.sum")


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def load_manifest() -> dict:
    manifest = json.loads(MANIFEST.read_text())
    patch = ROOT / "patches" / manifest["patch"]
    if sha256(patch) != manifest["patch_sha256"]:
        sys.exit(f"patch hash mismatch: {patch}")
    return manifest


def is_vendored(rel: str) -> bool:
    return rel in VENDORED_FILES or rel.startswith(VENDORED_PREFIXES)


def check(manifest: dict) -> int:
    bad = 0
    for rel, want in sorted(manifest["files_sha256"].items()):
        if not is_vendored(rel):
            continue
        path = VENDOR / rel
        if not path.exists():
            print(f"MISSING {rel}")
            bad += 1
        elif sha256(path) != want:
            print(f"MISMATCH {rel}")
            bad += 1
    if bad:
        print(f"masterdns vendored tree: {bad} problem(s)")
        return 1
    print("masterdns vendored tree verified against manifest")
    return 0


def prepare(manifest: dict) -> int:
    with tempfile.TemporaryDirectory() as tmp:
        src = Path(tmp) / "MasterDnsVPN"
        subprocess.run(["git", "clone", "--quiet", UPSTREAM, str(src)], check=True)
        subprocess.run(
            ["git", "-C", str(src), "checkout", "--quiet", manifest["base_commit"]],
            check=True,
        )
        patch = ROOT / "patches" / manifest["patch"]
        subprocess.run(["git", "-C", str(src), "apply", str(patch)], check=True)
        # Verify every manifest file before copying anything.
        for rel, want in manifest["files_sha256"].items():
            if sha256(src / rel) != want:
                sys.exit(f"patched tree hash mismatch: {rel}")
        if VENDOR.exists():
            shutil.rmtree(VENDOR)
        for rel in manifest["files_sha256"]:
            if not is_vendored(rel):
                continue
            dst = VENDOR / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(src / rel, dst)
    return check(manifest)


if __name__ == "__main__":
    manifest = load_manifest()
    sys.exit(check(manifest) if "--check" in sys.argv else prepare(manifest))
