#!/usr/bin/env python3
"""Print the minisign key id (16 upper-case hex digits) of a public key or of a signature file.

  python3 -I ci/key-id.py pub <public key file | public key string>
  python3 -I ci/key-id.py sig <signature file>

A public key is 'Ed' + 8-byte key id + 32-byte key (base64, the first line that is not a comment).
A signature file has the signature on its second line: 'Ed' or 'ED' + 8-byte key id + 64-byte signature.
The id is printed the way minisign prints it (the stored 8 bytes, reversed). Exit 1 on anything malformed.
"""
import base64, os, re, sys


def keynum(b64: str, algs: tuple, size: int) -> str:
    raw = base64.b64decode(b64, validate=True)
    if len(raw) != size or raw[:2].decode("latin-1") not in algs:
        raise ValueError("not a minisign key or signature")
    return raw[2:10][::-1].hex().upper()


def main() -> int:
    if len(sys.argv) != 3 or sys.argv[1] not in ("pub", "sig"):
        print(__doc__, file=sys.stderr)
        return 2
    kind, arg = sys.argv[1:]
    try:
        if kind == "pub":
            text = open(arg).read() if os.path.isfile(arg) else arg
            lines = [l.strip() for l in text.splitlines() if l.strip() and not l.startswith("untrusted comment:")]
            print(keynum(lines[0], ("Ed",), 42))
        else:
            lines = open(arg).read().splitlines()
            print(keynum(lines[1].strip(), ("Ed", "ED"), 74))
    except Exception as e:  # malformed input is a refusal, not a crash
        print(f"key-id: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
