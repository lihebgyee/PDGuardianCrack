#!/usr/bin/env python3
"""Build a permanently-licensed PDGuardian (roothide/arm64e) deb.

Pipeline: resolve upstream deb -> patch Security stub in pdguardiand /
PDGuardianPrefs -> add the offline licence generator -> re-sign with ldid ->
repack as ar + tar.gz with a bumped version.
"""
import argparse
import hashlib
import io
import os
import re
import shutil
import ssl
import struct
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)

import machopatch  # noqa: E402

PKG = "com.mallin.pdguardian"
SYMBOL = "_SecKeyVerifySignature"
DEFAULT_REPO = "https://mallinrepo.pages.dev"
FAT_MAGIC = b"\xca\xfe\xba\xbe"
MH_MAGIC_64 = 0xFEEDFACF

POSTINST_BLOCK = """# >>> PDGuardian crack: write the device-bound offline licence before the daemon starts
PDG_DIR=/usr/libexec
[ -d /var/jb/usr/libexec ] && PDG_DIR=/var/jb/usr/libexec
if [ -f "$PDG_DIR/pdglicensegen.py" ]; then
    PDG_PY=/usr/bin/python3
    [ -x "$PDG_PY" ] || PDG_PY=/var/jb/usr/bin/python3
    if [ -x "$PDG_PY" ]; then
        "$PDG_PY" "$PDG_DIR/pdglicensegen.py" >/dev/null 2>&1 || \\
            echo "PDGuardian crack: licence generation failed" >&2
    fi
fi
if [ -x "$PDG_DIR/pdglicensegen" ]; then
    "$PDG_DIR/pdglicensegen" >/dev/null 2>&1 || true
fi
# <<< PDGuardian crack
"""


def log(msg):
    print("[build] " + msg, flush=True)


def version_key(v):
    return [(0, int(p)) if p.isdigit() else (1, p) for p in re.split(r"[.\-+~]", v)]


def http_get(url):
    ctx = ssl._create_unverified_context()
    req = urllib.request.Request(url, headers={"User-Agent": "pdg-crack/1.0"})
    with urllib.request.urlopen(req, context=ctx, timeout=120) as resp:
        return resp.read()


def parse_packages(text):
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
    return stanzas


def local_debs(local_dir):
    out = []
    if not os.path.isdir(local_dir):
        return out
    for name in os.listdir(local_dir):
        if not (name.startswith(PKG + "_") and name.endswith(".deb")):
            continue
        body = name[len(PKG) + 1:-4]
        if "_" not in body:
            continue
        version, arch = body.rsplit("_", 1)
        out.append((version, arch, os.path.abspath(os.path.join(local_dir, name))))
    return out


def resolve_upstream(repo_url, version, deb_url, local_dir):
    if deb_url:
        log("using explicit deb: %s" % deb_url)
        return deb_url, {}, None

    candidates = local_debs(local_dir)
    pick = None
    if version:
        for ver, arch, path in candidates:
            if ver == version and arch == "iphoneos-arm64e":
                pick = (ver, arch, path)
                break
        if pick is None:
            for ver, arch, path in candidates:
                if ver == version:
                    pick = (ver, arch, path)
                    break
    elif candidates:
        pick = max(candidates, key=lambda c: version_key(c[0]))

    if pick:
        log("using bundled upstream %s %s" % (pick[0], pick[1]))
        return "file://" + pick[2], {}, pick[0]

    index = http_get(repo_url.rstrip("/") + "/Packages").decode("utf-8", "replace")
    stanzas = [s for s in parse_packages(index)
               if s.get("Package") == PKG and s.get("Architecture") == "iphoneos-arm64e"]
    if not stanzas:
        stanzas = [s for s in parse_packages(index)
                   if s.get("Package") == PKG and s.get("Architecture") == "iphoneos-arm64"]
    if not stanzas:
        raise SystemExit("no iphoneos-arm64e/arm64 stanza for %s in %s/Packages" % (PKG, repo_url))
    if version:
        stanzas = [s for s in stanzas if s.get("Version") == version]
        if not stanzas:
            raise SystemExit("version %s not found upstream" % version)
    stanzas.sort(key=lambda s: version_key(s.get("Version", "0")))
    chosen = stanzas[-1]
    url = chosen.get("Filename", "")
    if not url.startswith("http"):
        url = repo_url.rstrip("/") + "/" + url.lstrip("/")
    log("upstream %s %s" % (chosen["Version"], chosen.get("Architecture", "?")))
    return url, chosen, chosen["Version"]


def read_ar(path):
    data = open(path, "rb").read()
    if not data.startswith(b"!<arch>\n"):
        raise SystemExit("not an ar archive: " + path)
    members, p = {}, 8
    while p + 60 <= len(data):
        header = data[p:p + 60]
        name = header[0:16].decode("utf-8", "replace").strip().rstrip("/")
        size = int(header[48:58].decode("ascii").strip() or 0)
        members[name] = data[p + 60:p + 60 + size]
        p += 60 + size + (size & 1)
    return members


def extract_tar(payload, dest, label):
    with tarfile.open(fileobj=io.BytesIO(payload), mode="r:*") as tf:
        try:
            tf.extractall(dest, filter="fully_trusted")
        except TypeError:
            tf.extractall(dest)
    log("extracted %s" % label)


def extract_entitlements(path):
    data = open(path, "rb").read()
    if data[:4] == FAT_MAGIC:
        off, size = struct.unpack_from(">II", data, 16)
    else:
        off, size = 0, len(data)
    b = data[off:off + size]
    if struct.unpack_from("<I", b, 0)[0] != MH_MAGIC_64:
        return b""
    ncmds = struct.unpack_from("<I", b, 16)[0]
    o, sig = 32, None
    for _ in range(ncmds):
        c = struct.unpack_from("<I", b, o)[0]
        sz = struct.unpack_from("<I", b, o + 4)[0]
        if c == 0x1D:
            sig = (struct.unpack_from("<I", b, o + 8)[0],
                   struct.unpack_from("<I", b, o + 12)[0])
        o += sz
    if not sig:
        return b""
    so, ss = sig
    blob = b[so:so + ss]
    magic, _length, count = struct.unpack_from(">III", blob, 0)
    if magic != 0xFADE0CC0:
        return b""
    idx = 12
    for _ in range(count):
        typ, boff = struct.unpack_from(">II", blob, idx)
        idx += 8
        if typ == 0x5:  # CSSLOT_ENTITLEMENTS
            m, ln = struct.unpack_from(">II", blob, boff)
            if m == 0xFADE7171:
                return blob[boff + 8:boff + ln]
    return b""


def fat_slices(path):
    data = open(path, "rb").read()
    if data[:4] != FAT_MAGIC:
        return [(0, 0, 0, len(data))]
    count = struct.unpack_from(">I", data, 4)[0]
    out = []
    for i in range(count):
        cpu, sub, off, size, _align = struct.unpack_from(">IIIII", data, 8 + i * 20)
        out.append((cpu, sub, off, size))
    return out


def arch_name(cpu, sub):
    if cpu == 0x0100000C:
        return "arm64e" if (sub & 0x00FFFFFF) == 2 else "arm64"
    if cpu == 0x0000000C:
        return "armv7"
    return None


def sign_one(path, ldid):
    ents = extract_entitlements(path)
    if ents:
        entfile = path + ".entitlements"
        with open(entfile, "wb") as fh:
            fh.write(ents)
        res = subprocess.run([ldid, "-S" + entfile, path], capture_output=True, text=True)
        os.unlink(entfile)
        detail = "entitlements %d bytes" % len(ents)
    else:
        res = subprocess.run([ldid, "-S", path], capture_output=True, text=True)
        detail = "ad-hoc"
    if res.returncode != 0:
        raise SystemExit("ldid failed on %s: %s%s" % (path, res.stdout, res.stderr))
    return detail


def sign_remote(path, remote):
    """Sign on the jailbroken device with its own ldid (handles fat binaries)."""
    import secrets
    base = "/var/tmp/pdgsign-" + secrets.token_hex(4)
    name = os.path.basename(path)
    subprocess.run(["ssh", remote, "mkdir -p " + base], check=True, capture_output=True)
    ents = extract_entitlements(path)
    upload = [path]
    if ents:
        ent_local = os.path.join(os.path.dirname(path), name + ".ents")
        with open(ent_local, "wb") as fh:
            fh.write(ents)
        upload.append(ent_local)
    try:
        subprocess.run(["scp", "-q"] + upload + ["%s:%s/" % (remote, base)], check=True)
        if ents:
            cmd = "cd %s && ldid -S%s.ents %s" % (base, name, name)
        else:
            cmd = "cd %s && ldid -S %s" % (base, name)
        res = subprocess.run(["ssh", remote, cmd], capture_output=True, text=True)
        if res.returncode != 0:
            raise SystemExit("remote ldid failed on %s: %s%s" % (name, res.stdout, res.stderr))
        subprocess.run(["scp", "-q", "%s:%s/%s" % (remote, base, name), path], check=True)
    finally:
        if ents:
            os.unlink(ent_local)
        subprocess.run(["ssh", remote, "rm -rf " + base], capture_output=True)
    detail = "entitlements %d bytes" % len(ents) if ents else "ad-hoc"
    log("signed %s on device (%s)" % (name, detail))


def sign_macho(path, ldid, lipo, remote=""):
    if remote:
        sign_remote(path, remote)
        return
    if not ldid:
        log("ldid not found, %s left unsigned" % os.path.basename(path))
        return
    slices = fat_slices(path)
    if len(slices) <= 1 or not lipo:
        detail = sign_one(path, ldid)
        log("signed %s (%s)" % (os.path.basename(path), detail))
        return

    tmpdir = tempfile.mkdtemp(prefix="pdgsign-")
    try:
        pieces = []
        for idx, (cpu, sub, _off, _size) in enumerate(slices):
            name = arch_name(cpu, sub) or ("slice%d" % idx)
            thin = os.path.join(tmpdir, name)
            r = subprocess.run([lipo, "-thin", name, path, "-output", thin],
                               capture_output=True, text=True)
            if r.returncode != 0 or not os.path.exists(thin):
                raise SystemExit("lipo -thin %s failed: %s%s" % (name, r.stdout, r.stderr))
            detail = sign_one(thin, ldid)
            log("  %s slice %s (%s)" % (os.path.basename(path), name, detail))
            pieces.append(thin)
        merged = path + ".signed"
        r = subprocess.run([lipo, "-create"] + pieces + ["-output", merged],
                           capture_output=True, text=True)
        if r.returncode != 0:
            raise SystemExit("lipo -create failed: %s%s" % (r.stdout, r.stderr))
        shutil.copymode(path, merged)
        os.replace(merged, path)
        log("signed %s (fat, %d slices)" % (os.path.basename(path), len(pieces)))
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)


def md5sums(root):
    lines = []
    for dirpath, _dirs, files in os.walk(root):
        for name in sorted(files):
            full = os.path.join(dirpath, name)
            if os.path.islink(full):
                continue
            rel = os.path.relpath(full, root)
            digest = hashlib.md5(open(full, "rb").read()).hexdigest()
            lines.append("%s  %s" % (digest, rel))
    return "\n".join(lines) + "\n"


def make_targz(src_dir, out_path):
    epoch = int(os.environ.get("SOURCE_DATE_EPOCH", "1766100000"))
    with tarfile.open(out_path, "w:gz", format=tarfile.GNU_FORMAT) as tf:
        entries = []
        for dirpath, dirnames, filenames in os.walk(src_dir):
            dirnames.sort()
            for name in sorted(filenames):
                entries.append(os.path.join(dirpath, name))
            for name in sorted(dirnames):
                entries.append(os.path.join(dirpath, name))
        def add(path):
            rel = os.path.relpath(path, src_dir)
            arc = "./" if rel == "." else "./" + rel.replace(os.sep, "/")
            info = tf.gettarinfo(path, arcname=arc)
            info.uid = info.gid = 0
            info.uname = info.gname = "root"
            info.mtime = epoch
            if info.isreg():
                with open(path, "rb") as fh:
                    tf.addfile(info, fh)
            else:
                tf.addfile(info)
        add(src_dir)
        for path in entries:
            add(path)


def write_ar(path, members):
    with open(path, "wb") as fh:
        fh.write(b"!<arch>\n")
        for name, data in members:
            header = "%s%-12d%-6d%-6d%-8s%-10d`\n" % (
                name.ljust(16), 0, 0, 0, "100644", len(data))
            fh.write(header.encode("ascii"))
            fh.write(data)
            if len(data) & 1:
                fh.write(b"\n")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--version", default="", help="upstream version (empty = newest)")
    ap.add_argument("--deb-url", default="", help="explicit upstream deb url")
    ap.add_argument("--repo-url", default=DEFAULT_REPO)
    ap.add_argument("--local-dir", default=os.path.join(ROOT, "upstream"))
    ap.add_argument("--licensegen", default=os.path.join(ROOT, "licensegen", "pdglicensegen.py"))
    ap.add_argument("--ldid", default="")
    ap.add_argument("--lipo", default="")
    ap.add_argument("--out", default=os.path.join(ROOT, "out"))
    ap.add_argument("--workdir", default="")
    ap.add_argument("--skip-sign", action="store_true")
    ap.add_argument("--sign-remote", default="", help="ssh host with ldid (e.g. root)")
    args = ap.parse_args()

    work = args.workdir or tempfile.mkdtemp(prefix="pdg-build-")
    os.makedirs(work, exist_ok=True)
    os.makedirs(args.out, exist_ok=True)

    url, stanza, resolved = resolve_upstream(args.repo_url, args.version,
                                             args.deb_url, args.local_dir)
    if url.startswith("file://"):
        deb_bytes = open(url[7:], "rb").read()
    else:
        deb_bytes = http_get(url)
    log("downloaded %d bytes" % len(deb_bytes))

    upstream_path = os.path.join(work, "upstream.deb")
    with open(upstream_path, "wb") as fh:
        fh.write(deb_bytes)
    if stanza.get("SHA256"):
        got = hashlib.sha256(deb_bytes).hexdigest()
        if got != stanza["SHA256"]:
            raise SystemExit("upstream sha256 mismatch")

    members = read_ar(upstream_path)
    data_name = next((n for n in members if n.startswith("data.tar")), None)
    ctrl_name = next((n for n in members if n.startswith("control.tar")), None)
    if not data_name or not ctrl_name:
        raise SystemExit("upstream deb has no data/control archive")
    log("archives: %s / %s" % (ctrl_name, data_name))

    stage = os.path.join(work, "root")
    ctl = os.path.join(work, "control")
    for p in (stage, ctl):
        shutil.rmtree(p, ignore_errors=True)
        os.makedirs(p)
    extract_tar(members[data_name], stage, data_name)
    extract_tar(members[ctrl_name], ctl, ctrl_name)

    prefix = "var/jb" if os.path.isdir(os.path.join(stage, "var/jb")) else ""
    log("data prefix: /%s" % prefix)

    ldid = "" if args.skip_sign else (args.ldid or shutil.which("ldid"))
    lipo = args.lipo or shutil.which("lipo")
    if ldid and not lipo:
        guess = os.path.join(os.path.dirname(ldid), "lipo")
        if os.path.exists(guess):
            lipo = guess
    if not args.skip_sign and not args.sign_remote and not ldid:
        log("WARNING: ldid not found; binaries will not be re-signed")

    targets = [
        "usr/libexec/pdguardiand",
        "Library/PreferenceBundles/PDGuardianPrefs.bundle/PDGuardianPrefs",
    ]
    total = 0
    for rel in targets:
        path = os.path.join(stage, prefix, rel)
        if not os.path.isfile(path):
            raise SystemExit("missing binary: " + rel)
        n, report = machopatch.patch_file(path, SYMBOL)
        for cpu, sub, slots, sites, already in report:
            log("patch %-24s cpu=%#x sub=%d slots=%d stubs=%s" %
                (os.path.basename(path), cpu, sub, slots, sites))
        total += n
        if n == 0:
            log("WARNING: %s had no patchable stub (already patched?)" % rel)
    if total == 0:
        raise SystemExit("no stubs patched; refusing to build")
    log("patched %d stubs" % total)

    lic_src = args.licensegen
    if not os.path.isfile(lic_src):
        raise SystemExit("licence generator not found: " + lic_src)
    lic_dir = os.path.join(stage, prefix, "usr/libexec")
    os.makedirs(lic_dir, exist_ok=True)
    if lic_src.endswith(".py"):
        lic_dst = os.path.join(lic_dir, "pdglicensegen.py")
    else:
        lic_dst = os.path.join(lic_dir, "pdglicensegen")
    shutil.copy2(lic_src, lic_dst)
    os.chmod(lic_dst, 0o755)
    if lic_dst.endswith(".py"):
        os.chmod(lic_dst, 0o644)
    log("installed %s" % os.path.basename(lic_dst))

    postinst_path = os.path.join(ctl, "postinst")
    if os.path.isfile(postinst_path):
        text = open(postinst_path, encoding="utf-8").read()
        if "PDGuardian crack" not in text:
            lines = text.splitlines(True)
            if lines and lines[0].startswith("#!"):
                text = lines[0] + POSTINST_BLOCK + "".join(lines[1:])
            else:
                text = POSTINST_BLOCK + text
            open(postinst_path, "w", encoding="utf-8").write(text)
            os.chmod(postinst_path, 0o755)
    else:
        open(postinst_path, "w", encoding="utf-8").write("#!/bin/sh\n" + POSTINST_BLOCK)
        os.chmod(postinst_path, 0o755)

    control_path = os.path.join(ctl, "control")
    control = open(control_path, encoding="utf-8").read()
    am = re.search(r"^Architecture:\s*(.+)$", control, re.M)
    package_arch = am.group(1).strip() if am else "iphoneos-arm64e"
    mv = re.search(r"^Version:\s*(.+)$", control, re.M)
    upstream_version = mv.group(1).strip() if mv else (resolved or "0")
    new_version = upstream_version + "-crack1"
    control = re.sub(r"^Version:.*$", "Version: " + new_version, control, count=1, flags=re.M)
    open(control_path, "w", encoding="utf-8").write(control)

    with open(os.path.join(ctl, "md5sums"), "w", encoding="utf-8") as fh:
        fh.write(md5sums(stage))

    for rel in targets:
        sign_macho(os.path.join(stage, prefix, rel), ldid, lipo, args.sign_remote)

    data_tgz = os.path.join(work, "data.tar.gz")
    ctrl_tgz = os.path.join(work, "control.tar.gz")
    make_targz(stage, data_tgz)
    make_targz(ctl, ctrl_tgz)

    flavour = "roothide" if package_arch.endswith("arm64e") else "rootless"
    out_name = "PDGuardianCrack-%s-%s-%s.deb" % (
        new_version, flavour, package_arch.split("-")[-1])
    out_path = os.path.join(args.out, out_name)
    write_ar(out_path, [
        ("debian-binary", b"2.0\n"),
        ("control.tar.gz", open(ctrl_tgz, "rb").read()),
        ("data.tar.gz", open(data_tgz, "rb").read()),
    ])
    digest = hashlib.sha256(open(out_path, "rb").read()).hexdigest()
    with open(out_path + ".sha256", "w", encoding="utf-8") as fh:
        fh.write("%s  %s\n" % (digest, out_name))
    with open(os.path.join(args.out, "build-info.txt"), "w", encoding="utf-8") as fh:
        fh.write("package=%s\nversion=%s\narch=%s\nupstream=%s\nsha256=%s\nbuilt=%s\n" % (
            PKG, new_version, package_arch, upstream_version, digest,
            time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())))
    log("package version: %s" % new_version)
    log("wrote %s (%d bytes)" % (out_path, os.path.getsize(out_path)))
    log("sha256 %s" % digest)


if __name__ == "__main__":
    main()
