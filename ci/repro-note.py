#!/usr/bin/env python3
"""Print the `xone:reproducible` statement of a release provenance file.

  python3 -I ci/repro-note.py <built x86_64 musl binary | -> [second builder sha256]

The statement claims two-builder reproducibility only when the second builder's sha256 of the
x86_64 musl binary is given and equals the sha256 of the binary built here. With no second sha256,
or with no x86_64 binary in this build, it says single-builder, rebuild pending. A second sha256
that differs is recorded as a mismatch: the statement is printed and the exit status is 3.

Exit status: 0 statement printed; 3 statement printed, the second sha256 does not match; 2 error,
nothing printed: a second sha256 that is not 64 hex digits, one given when this build has no
x86_64 binary, a binary that cannot be read, or wrong arguments.
"""
import hashlib, re, sys

MISMATCH = 3

PREFIX = "SOURCE_DATE_EPOCH, path remap and no build id; "
SHA_RE = re.compile(r"[0-9a-f]{64}")


def note(built, second):
    """built: sha256 of the x86_64 musl binary of this build, or None. second: the other builder's sha256, or ''."""
    second = second.strip().lower()
    if not second:
        return PREFIX + "single-builder; rebuild pending"
    if not SHA_RE.fullmatch(second):
        raise ValueError("the second builder sha256 is not 64 hex digits")
    if built is None:
        raise ValueError("a second builder sha256 was given, but this build has no x86_64 musl binary")
    if second == built:
        return PREFIX + "two builders produced the same x86_64 musl sha256 " + built
    return PREFIX + "single-builder; the second builder's x86_64 musl sha256 " + second + " does not match " + built


def main(argv):
    if len(argv) not in (2, 3):
        print(__doc__.strip(), file=sys.stderr)
        return 2
    built = None
    if argv[1] != "-":
        try:
            with open(argv[1], "rb") as f:
                built = hashlib.sha256(f.read()).hexdigest()
        except OSError as err:
            print("repro-note: cannot read the binary: " + (err.strerror or str(err)), file=sys.stderr)
            return 2
    second = argv[2] if len(argv) == 3 else ""
    try:
        text = note(built, second)
    except ValueError as err:
        print("repro-note: " + str(err), file=sys.stderr)
        return 2
    print(text)
    return MISMATCH if second.strip() and second.strip().lower() != built else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
