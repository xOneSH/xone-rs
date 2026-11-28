import re
import unittest
from pathlib import Path

OPS = Path(__file__).resolve().parents[2] / "ops"


def env(p):
    d = {}
    for l in (OPS / "presets" / p).read_text().splitlines():
        if "=" in l and not l.startswith("#"):
            k, v = l.split("=", 1)
            d[k] = v
    return d


class Presets(unittest.TestCase):
    def test_follower_has_no_public_rpc_or_mining(self):
        e = env("follower.env")
        self.assertEqual(e["XONE_HTTP_ADDR"], "127.0.0.1")
        self.assertNotIn("XONE_WS", e)
        self.assertNotIn("0.0.0.0", (OPS / "presets/follower.env").read_text().replace("# ", ""))
        self.assertFalse(any("MINE" in k for k in e))

    def test_rpc_provider_serves_only_declared_apis_on_loopback(self):
        e = env("rpc-provider.env")
        safe = {"eth", "net", "web3"}
        for k in ("XONE_HTTP_API", "XONE_WS_API"):
            self.assertLessEqual(set(e[k].split(",")), safe)
        for k, v in e.items():
            if k.endswith("_ADDR"):
                self.assertEqual(v, "127.0.0.1", k)

    def test_proxy_blocks_management_and_bounds_requests(self):
        t = (OPS / "proxy/nginx-rpc.conf").read_text()
        ports = set(re.findall(r"proxy_pass http://127\.0\.0\.1:(\d+)", t))
        self.assertEqual(ports, {"8545", "8546"})
        for must in ("client_max_body_size", "proxy_read_timeout", "limit_req ", "location / { return 404; }", "limit_except POST"):
            self.assertIn(must, t)
        self.assertNotIn("BEGIN", t)
        self.assertIn("/etc/xone/tls/privkey.pem", t)


if __name__ == "__main__":
    unittest.main()
