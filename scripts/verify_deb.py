#!/usr/bin/env python3
"""Structural verification of a packaged crack deb."""
import hashlib
import os
import shutil
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import build_package  # noqa: E402
import machopatch  # noqa: E402

BINARIES = (
    "usr/libexec/pdguardiand",
    "Library/PreferenceBundles/PDGuardianPrefs.bundle/PDGuardianPrefs",
)


def main():
    deb = sys.argv[1]
    members = build_package.read_ar(deb)
    for name in ("debian-binary", "control.tar.gz", "data.tar.gz"):
        assert name in members, "missing " + name

    root = "/tmp/pdg-verify-data"
    shutil.rmtree(root, ignore_errors=True)
    os.makedirs(root)
    build_package.extract_tar(members["data.tar.gz"], root, "data.tar.gz")

    prefix = "var/jb/" if os.path.isdir(os.path.join(root, "var/jb")) else ""
    for rel in BINARIES:
        path = os.path.join(root, prefix + rel)
        assert os.path.isfile(path), "missing " + rel
        n, report = machopatch.patch_file(path, "_SecKeyVerifySignature", write=False)
        for row in report:
            print("  %s cpu=%#x sub=%d slots=%d remaining=%s" %
                  (rel, row[0], row[1], row[2], row[3]))
        assert n == 0, "SecKeyVerifySignature stub still patchable in " + rel

    lic_py = os.path.join(root, prefix + "usr/libexec/pdglicensegen.py")
    lic_bin = os.path.join(root, prefix + "usr/libexec/pdglicensegen")
    assert os.path.isfile(lic_py) or os.path.isfile(lic_bin), "missing pdglicensegen"
    if os.path.isfile(lic_py):
        assert b"device_digest" in open(lic_py, "rb").read(), "bad pdglicensegen.py"

    ctl = "/tmp/pdg-verify-ctl"
    shutil.rmtree(ctl, ignore_errors=True)
    os.makedirs(ctl)
    build_package.extract_tar(members["control.tar.gz"], ctl, "control.tar.gz")
    postinst = open(os.path.join(ctl, "postinst"), encoding="utf-8").read()
    assert "pdglicensegen" in postinst, "postinst does not generate licence"
    control = open(os.path.join(ctl, "control"), encoding="utf-8").read()
    assert "Version:" in control
    print("control version:", [l for l in control.splitlines() if l.startswith("Version:")][0])
    print("layout OK:", deb)
    print("sha256:", hashlib.sha256(open(deb, "rb").read()).hexdigest())


if __name__ == "__main__":
    main()
