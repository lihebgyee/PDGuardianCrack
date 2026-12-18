#!/usr/bin/env python3
"""PDGuardian offline licence generator (device side, no compilation needed).

Writes /var/mobile/Library/Preferences/com.mallin.pdguardian.license.plist with a
device-bound PDG1 token.  Run as root from the package postinst, or with --print.
"""
import base64
import ctypes
import hashlib
import json
import os
import plistlib
import random
import sys
import time

LICENSE_PATH = "/var/mobile/Library/Preferences/com.mallin.pdguardian.license.plist"
TRIAL_PATH = "/var/mobile/Library/Preferences/com.mallin.pdguardian.trial.plist"
DOMAIN = b"com.mallin.pdguardian/device/v1"
PRODUCT = "com.mallin.pdguardian"
UTF8 = 0x08000100

CF = "/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation"
MG = "/usr/lib/libMobileGestalt.dylib"


def _load(path):
    try:
        return ctypes.CDLL(path)
    except OSError:
        return None


def copy_serial():
    """MGCopyAnswer("SerialNumber") via ctypes."""
    cf = _load(CF)
    mg = _load(MG)
    if not cf or not mg:
        return None
    try:
        create = cf.CFStringCreateWithCString
        create.restype = ctypes.c_void_p
        create.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_uint32]

        get_c = cf.CFStringGetCString
        get_c.restype = ctypes.c_bool
        get_c.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_long, ctypes.c_uint32]

        release = cf.CFRelease
        release.argtypes = [ctypes.c_void_p]

        answer = mg.MGCopyAnswer
        answer.restype = ctypes.c_void_p
        answer.argtypes = [ctypes.c_void_p]

        key = create(None, b"SerialNumber", UTF8)
        if not key:
            return None
        value = answer(key)
        release(key)
        if not value:
            return None
        buf = ctypes.create_string_buffer(256)
        ok = get_c(value, buf, 256, UTF8)
        release(value)
        return buf.value.decode("utf-8", "ignore") if ok else None
    except Exception:
        return None


def normalize(serial):
    if not serial:
        return None
    out = "".join(ch for ch in serial.upper() if ch.isdigit() or "A" <= ch <= "Z")
    return out or None


def device_digest(serial):
    payload = DOMAIN + b"\x00" + serial.encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def trial_digest():
    try:
        with open(TRIAL_PATH, "rb") as fh:
            data = plistlib.load(fh)
        value = str(data.get("Device", "")).lower()
        if len(value) == 64 and all(c in "0123456789abcdef" for c in value):
            return value
    except Exception:
        pass
    return None


def b64url(raw):
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def make_token(device):
    ident = hashlib.sha256(os.urandom(16)).hexdigest()[:32]
    issued = int(time.time()) - 60
    payload = (
        '{"device":"%s","exp":0,"iat":%d,"id":"%s","product":"%s","v":1}'
        % (device, issued, ident, PRODUCT)
    ).encode("utf-8")
    sig = bytes(random.getrandbits(8) for _ in range(64))
    return "PDG1.%s.%s" % (b64url(payload), b64url(sig))


def write_license(token):
    directory = os.path.dirname(LICENSE_PATH)
    if not os.path.isdir(directory):
        os.makedirs(directory, 0o755)
    data = plistlib.dumps({"LicenseKey": token}, fmt=plistlib.FMT_XML)
    tmp = LICENSE_PATH + ".cracktmp"
    with open(tmp, "wb") as fh:
        fh.write(data)
    os.chmod(tmp, 0o644)
    try:
        if os.geteuid() == 0:
            os.chown(tmp, 501, 501)
    except Exception:
        pass
    os.replace(tmp, LICENSE_PATH)


def main():
    print_only = "--print" in sys.argv
    serial = normalize(copy_serial())
    device = device_digest(serial) if serial else trial_digest()
    if not device:
        sys.stderr.write("pdglicensegen: cannot determine device digest\n")
        return 2
    token = make_token(device)
    if print_only:
        print("serial=%s" % (serial or "(unavailable)"))
        print("digest=%s" % device)
        print("token=%s" % token)
        return 0
    write_license(token)
    print("pdglicensegen: licence written for %s" % device)
    return 0


if __name__ == "__main__":
    sys.exit(main())
