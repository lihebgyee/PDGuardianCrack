#!/usr/bin/env python3
"""Validate a `pdglicensegen --print` dump against the daemon's parser rules."""
import base64
import json
import re
import sys


def b64url_decode(text):
    pad = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + pad)


def main():
    text = open(sys.argv[1], encoding="utf-8").read()
    fields = dict(re.findall(r"^(\w+)=(.*)$", text, re.M))
    token = fields["token"]
    digest = fields["digest"]

    parts = token.split(".")
    assert len(parts) == 3, "token must have 3 components"
    assert parts[0] == "PDG1", "token prefix"

    payload = b64url_decode(parts[1])
    sig = b64url_decode(parts[2])

    obj = json.loads(payload)
    assert set(obj) == {"device", "exp", "iat", "id", "product", "v"}, obj.keys()
    canon = json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()
    assert canon == payload, "payload is not canonical sorted JSON"

    assert re.fullmatch(r"[0-9a-f]{64}", obj["device"]), obj["device"]
    assert obj["device"] == digest, "printed digest mismatch"
    assert re.fullmatch(r"[0-9a-f]{32}", obj["id"]), obj["id"]
    assert obj["product"] == "com.mallin.pdguardian"
    assert obj["exp"] == 0
    assert obj["v"] == 1
    assert isinstance(obj["iat"], int) and obj["iat"] > 1600000000

    assert len(sig) == 64, "signature must be 64 bytes"
    for comp in parts[1:]:
        assert re.fullmatch(r"[A-Za-z0-9_-]+", comp), "non base64url characters"

    print("token OK: device=%s len(payload)=%d len(sig)=%d" %
          (obj["device"], len(payload), len(sig)))


if __name__ == "__main__":
    main()
