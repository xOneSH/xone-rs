#!/usr/bin/env python3
"""Validate a CBOM (CycloneDX 1.7 JSON) against the vendored schemas in ci/schemas/cyclonedx.

  python3 ci/validate-cbom.py <cbom.json> [--schemas DIR]

Every $ref is resolved from DIR (default ci/schemas/cyclonedx); a reference to any other location
fails, so the check makes no network call. The formats iri-reference and idn-email are not checked
(the validator has no checker for them); every other keyword is. Needs fastjsonschema
(pure Python, no dependencies): pip install fastjsonschema==2.22.3. Exit 0 valid, 1 invalid, 2 setup.
"""
import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BASE = "http://cyclonedx.org/schema/"  # the $id prefix of every vendored schema
FILES = ["bom-1.7.schema.json", "spdx.schema.json", "jsf-0.82.schema.json", "cryptography-defs.schema.json"]


def validator(schemas):
    try:
        import fastjsonschema
    except ImportError:
        print("validate-cbom: fastjsonschema is not installed for this python "
              f"({sys.executable}); pip install fastjsonschema==2.22.3, or set PYTHON to one that has it",
              file=sys.stderr)
        sys.exit(2)
    docs = {}
    for f in FILES:
        d = json.loads((schemas / f).read_text(encoding="utf-8"))
        if d.get("$id") != BASE + f:
            raise ValueError(f"{schemas / f} has $id {d.get('$id')!r}, want {BASE + f!r}")
        docs[BASE + f] = d

    def local(uri):
        if uri not in docs:
            raise ValueError(f"validate-cbom: $ref {uri} is not a vendored schema (no network lookups)")
        return docs[uri]

    return fastjsonschema.compile(
        docs[BASE + FILES[0]],
        handlers={"http": local, "https": local},
        formats={"iri-reference": lambda s: True, "idn-email": lambda s: True},
    ), fastjsonschema.JsonSchemaValueException


def main():
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    p.add_argument("cbom")
    p.add_argument("--schemas", default=str(ROOT / "ci/schemas/cyclonedx"))
    a = p.parse_args()
    try:
        check, invalid = validator(Path(a.schemas))
    except (OSError, ValueError) as e:
        print(f"validate-cbom: {e}", file=sys.stderr)
        return 2
    try:
        doc = json.loads(Path(a.cbom).read_text(encoding="utf-8"))
        if doc.get("specVersion") != "1.7":
            raise invalid(f"specVersion is {doc.get('specVersion')!r}, want '1.7'")
        check(doc)
    except invalid as e:
        print(f"validate-cbom: {a.cbom} is not valid CycloneDX 1.7: {e.message}", file=sys.stderr)
        return 1
    print(f"validate-cbom: {a.cbom} is valid CycloneDX 1.7 ({len(doc.get('components', []))} components)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
