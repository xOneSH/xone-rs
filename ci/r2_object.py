#!/usr/bin/env python3
"""Put or delete one object on a Cloudflare R2 bucket through the S3 API.

Credentials come from the environment (R2_ACCESS_KEY_ID, R2_SECRET_ACCESS_KEY,
R2_ENDPOINT, R2_BUCKET). Nothing is logged except the key and the HTTP status.
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import hmac
import os
import sys
import urllib.request
import urllib.error


def die(msg: str, code: int = 1) -> None:
    print(f"r2_object: {msg}", file=sys.stderr)
    raise SystemExit(code)


def env(name: str) -> str:
    v = os.environ.get(name, "").strip()
    if not v:
        die(f"{name} is not set")
    return v


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sign(key: bytes, msg: str) -> bytes:
    return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()


def authorization(method: str, url_path: str, host: str, body: bytes, now: dt.datetime, access: str, secret: str, region: str) -> tuple[dict[str, str], str]:
    amz_date = now.strftime("%Y%m%dT%H%M%SZ")
    datestamp = now.strftime("%Y%m%d")
    payload_hash = sha256_hex(body)
    headers = {
        "host": host,
        "x-amz-content-sha256": payload_hash,
        "x-amz-date": amz_date,
    }
    signed_headers = ";".join(sorted(headers))
    canonical_headers = "".join(f"{k}:{headers[k]}\n" for k in sorted(headers))
    canonical = f"{method}\n{url_path}\n\n{canonical_headers}\n{signed_headers}\n{payload_hash}"
    scope = f"{datestamp}/{region}/s3/aws4_request"
    string_to_sign = f"AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{sha256_hex(canonical.encode())}"
    k_date = sign(("AWS4" + secret).encode("utf-8"), datestamp)
    k_region = sign(k_date, region)
    k_service = sign(k_region, "s3")
    k_signing = sign(k_service, "aws4_request")
    sig = hmac.new(k_signing, string_to_sign.encode(), hashlib.sha256).hexdigest()
    headers["Authorization"] = (
        f"AWS4-HMAC-SHA256 Credential={access}/{scope}, SignedHeaders={signed_headers}, Signature={sig}"
    )
    return headers, payload_hash


def request(method: str, key: str, body: bytes) -> int:
    endpoint = env("R2_ENDPOINT").rstrip("/")
    bucket = env("R2_BUCKET")
    access = env("R2_ACCESS_KEY_ID")
    secret = env("R2_SECRET_ACCESS_KEY")
    region = os.environ.get("R2_REGION", "auto").strip() or "auto"
    if "://" not in endpoint:
        die("R2_ENDPOINT must be an https URL")
    host = endpoint.split("://", 1)[1].split("/", 1)[0]
    # path-style: /bucket/key
    url_path = "/" + bucket + "/" + key.lstrip("/")
    url = endpoint + url_path
    now = dt.datetime.now(dt.timezone.utc)
    headers, _ = authorization(method, url_path, host, body, now, access, secret, region)
    if method in ("PUT", "POST") and body:
        headers["Content-Length"] = str(len(body))
    req = urllib.request.Request(url, data=body if method in ("PUT", "POST") else None, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            return resp.getcode() or 0
    except urllib.error.HTTPError as e:
        # never print the body: it can contain request ids only, but stay quiet
        die(f"{method} {key} failed: HTTP {e.code}", 2)
    except urllib.error.URLError as e:
        die(f"{method} {key} failed: {e.reason}", 2)
    return 0


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest="cmd", required=True)
    put = sub.add_parser("put", help="upload one file")
    put.add_argument("key")
    put.add_argument("file")
    delete = sub.add_parser("delete", help="delete one object")
    delete.add_argument("key")
    args = p.parse_args()
    if args.cmd == "put":
        path = args.file
        if not os.path.isfile(path):
            die(f"not a file: {path}")
        with open(path, "rb") as f:
            body = f.read()
        code = request("PUT", args.key, body)
        print(f"put {args.key} {code} {len(body)}")
    elif args.cmd == "delete":
        code = request("DELETE", args.key, b"")
        print(f"delete {args.key} {code}")
    else:
        die("unknown command")


if __name__ == "__main__":
    main()
