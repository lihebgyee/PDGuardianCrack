#!/usr/bin/env python3
"""Print the newest rootless PDGuardian version advertised by the upstream repo."""
import argparse
import os
import re
import ssl
import urllib.request


def version_key(v):
    return [(0, int(p)) if p.isdigit() else (1, p) for p in re.split(r"[.\-+~]", v)]


def local_latest(local_dir, package, arch):
    best = None
    if not os.path.isdir(local_dir):
        return None
    for name in os.listdir(local_dir):
        if not (name.startswith(package + "_") and name.endswith(".deb")):
            continue
        body = name[len(package) + 1:-4]
        if "_" not in body:
            continue
        version, a = body.rsplit("_", 1)
        if a != arch:
            continue
        if best is None or version_key(version) > version_key(best):
            best = version
    return best


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo-url", default="https://mallinrepo.pages.dev")
    ap.add_argument("--package", default="com.mallin.pdguardian")
    ap.add_argument("--arch", default="iphoneos-arm64e")
    ap.add_argument("--local-dir", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "upstream"))
    args = ap.parse_args()

    try:
        text = fetch(args.repo_url.rstrip("/") + "/Packages").decode("utf-8", "replace")
    except Exception as exc:  # noqa: BLE001
        fallback = local_latest(args.local_dir, args.package, args.arch)
        if not fallback:
            pinned = os.path.join(args.local_dir, "version.txt")
            if os.path.isfile(pinned):
                fallback = open(pinned, encoding="utf-8").read().strip() or None
        if fallback:
            print(fallback)
            return
        raise SystemExit("cannot fetch upstream index and no bundled deb: %s" % exc)

    stanzas, cur = [], {}
    for line in text.splitlines():
        if not line.strip():
            if cur:
                stanzas.append(cur)
                cur = {}
            continue
        if line[0] in " \t":
            continue
        if ":" in line:
            k, v = line.split(":", 1)
            cur[k.strip()] = v.strip()
    if cur:
        stanzas.append(cur)

    rows = [s for s in stanzas
            if s.get("Package") == args.package and s.get("Architecture") == args.arch]
    if not rows:
        raise SystemExit("package not found upstream")
    rows.sort(key=lambda s: version_key(s.get("Version", "0")))
    print(rows[-1]["Version"])


if __name__ == "__main__":
    main()
