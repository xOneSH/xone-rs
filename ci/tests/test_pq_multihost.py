"""labs/pq/profile-smoke/multihost.py: no firewall commands, no default SSH user or port, every output scrubbed."""
import contextlib
import io
import re
import unittest
from types import SimpleNamespace
from unittest.mock import patch
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "labs/pq/profile-smoke/multihost.py"


def left_out_of_this_tree():
    """True when the harness is absent because ci/public-snapshot-exclude.txt lists its directory (the public tree).
    Absent and not listed: False, so the tests run and fail, never skip."""
    if SCRIPT.exists():
        return False
    listed = (ROOT / "ci/public-snapshot-exclude.txt").read_text().splitlines()
    return any(l.strip().rstrip("/") == "labs/pq/profile-smoke" for l in listed)


def load():
    import importlib.util
    s = importlib.util.spec_from_file_location("multihost", SCRIPT)
    m = importlib.util.module_from_spec(s)
    s.loader.exec_module(m)
    return m


# documentation addresses only (RFC 5737 and RFC 3849), built at run time
V4 = ".".join(["203", "0", "113", "7"])
V4_OTHER = ".".join(["198", "51", "100", "23"])
V6 = "2001:db8:" + "85a3::8a2e:370:7334"
NODE_ID = "ab" * 64
BASE = ["--xone", "/no/such/xone", "--pair", "leanxmss", "--chain-id", "6123", "--keys", "/no/keys",
        "--workdir", "/no/work", "--validators", "4", "--hosts", "lab-a,lab-b"]


@unittest.skipIf(left_out_of_this_tree(), "labs/pq/profile-smoke is not in this tree: the public tree leaves it out (ci/public-snapshot-exclude.txt)")
class MultiHost(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.m = load()

    def test_scrub_ipv4_known_becomes_alias_other_redacted(self):
        out = self.m.scrub_ids(f"peer {V4}:13300 and {V4_OTHER} up, rpc 127.0.0.1:13400", {V4: "lab-a"})
        self.assertEqual(out, "peer lab-a:13300 and <redacted> up, rpc 127.0.0.1:13400")

    def test_scrub_ipv6(self):
        out = self.m.scrub_ids(f"listen [{V6}]:13300 and {V6}. loopback ::1", {})
        self.assertNotIn("2001:db8", out)
        self.assertIn("[<redacted>]:13300", out)
        self.assertIn("<redacted>.", out)
        self.assertIn("::1", out)
        for kept in ("12:00:00", "xone_p2p::dial", "aa:bb:cc:dd:ee:ff"):
            self.assertEqual(self.m.scrub_ids(kept, {}), kept)

    def test_scrub_enode(self):
        out = self.m.scrub_ids(f'["enode://{NODE_ID}@{V4}:13301?discport=0"]', {V4: "lab-a"})
        self.assertEqual(out, '["enode://<redacted>"]')
        self.assertNotIn(NODE_ID, out)

    def test_scrub_hostname(self):
        out = self.m.scrub_ids("dial lab-a.example.net then node9.corp.example.com, wrote run.log and summary.json",
                               {"lab-a.example.net": "lab-a"})
        self.assertEqual(out, "dial lab-a then <redacted>, wrote run.log and summary.json")
        stats = self.m.S.STATS_HOST.split(":")[0]
        self.assertEqual(self.m.scrub_ids("ethstats " + stats, {}), "ethstats " + stats)

    def test_out_scrubs_run_log_and_secret(self):
        o = self.m.IdOut("s3cr3tvalue99@stats.example.invalid:443", {V4: "lab-a"})
        o.log = io.StringIO()
        with contextlib.redirect_stdout(io.StringIO()):
            o.say(f"START on {V4} key s3cr3tvalue99")
        self.assertEqual(o.log.getvalue(), "START on lab-a key ***\n")

    def _parse_error(self, argv):
        err = io.StringIO()
        with contextlib.redirect_stderr(err), self.assertRaises(SystemExit) as cm:
            self.m.parse_args(argv)
        self.assertEqual(cm.exception.code, 2)
        return err.getvalue()

    def test_ssh_user_has_no_default(self):
        self.assertIn("--ssh-user", self._parse_error(BASE + ["--ssh-port", "2222"]))

    def test_ssh_port_has_no_default(self):
        self.assertIn("--ssh-port", self._parse_error(BASE + ["--ssh-user", "lab"]))

    def test_ssh_user_and_port_given_parse(self):
        a = self.m.parse_args(BASE + ["--ssh-user", "lab", "--ssh-port", "2222"])
        self.assertEqual((a.ssh_user, a.ssh_port), ("lab", 2222))

    def test_remote_node_lifts_inbound_prefix_cap(self):
        a = self.m.parse_args(BASE + ["--ssh-user", "lab", "--ssh-port", "2222"])
        a.ethstats_plaintext = False
        a.workdir, a.keys, a.xone = Path("/r/w"), Path("/r/keys"), Path("/r/xone")
        argv = self.m.host_node_cmd(a, 1, "@stats.example:3000", V4)
        self.assertEqual(argv[argv.index("--p2p.addr") + 1], V4)
        self.assertEqual(argv[argv.index("--nat") + 1], f"extip:{V4}")
        self.assertEqual(argv.count("--p2p.inbound-per-prefix"), 1)
        self.assertEqual(argv[argv.index("--p2p.inbound-per-prefix") + 1], "0")

    def test_hosts_take_aliases_not_addresses(self):
        self.assertEqual(self.m.parse_hosts("lab-a, lab_b"), ["lab-a", "lab_b"])
        for bad in (V4, V6, f"lab-a,{V4}", "lab-a.example.net", "lab@a", "lab-a,lab-a"):
            with self.assertRaises(SystemExit):
                self.m.parse_hosts(bad)

    def test_precheck_is_a_tcp_connect_only(self):
        class Sock:
            def close(self):
                pass

        def connect(target, timeout):
            port = target[1]
            if port == 1:
                return Sock()
            if port == 2:
                raise ConnectionRefusedError()
            raise TimeoutError()
        bad = self.m.port_precheck([("lab-a", V4, 1), ("lab-a", V4, 2), ("lab-b", V4_OTHER, 3)], connect=connect)
        self.assertEqual(bad, [("lab-b", 3, "timed out")])

    def test_stat_reports_per_node_rss_distribution(self):
        multi = self.m.Multi(SimpleNamespace(base_port=13300, hosts=["lab-a"]), None, None, {})
        multi.pids = {"lab-a": [11, 12, 13]}
        with patch.object(self.m, "ssh", return_value="12\n0.25\n1024\n2048\n4096\n"):
            stat = multi.stat("lab-a")
        self.assertEqual(stat, {"mem_avail_gb": 12, "load": 0.25, "nodes_rss_mb": 7,
                                "nodes_rss_mb_mean": 2.33,
                                "nodes_rss_mb_min": 1.0, "nodes_rss_mb_max": 4.0})

    def test_host_facts_scrubs_and_decodes_receipt(self):
        multi = self.m.Multi(SimpleNamespace(hosts=["lab-a"]), None, SimpleNamespace(scrub=lambda value: value), {})
        facts = {"cpu_model": "Example CPU", "cpu_cores": 8, "ram_mb": 32768,
                 "kernel": "6.1.0", "other_heavy_processes": [{"name": "worker", "cpu_percent": 12.5}]}
        with patch.object(self.m, "ssh", return_value=__import__("json").dumps(facts)):
            self.assertEqual(multi.host_facts("lab-a"), facts)

    def test_no_firewall_command_in_script(self):
        text = SCRIPT.read_text()
        hits = re.findall(r"(?i)\b(?:ufw|iptables|ip6tables|nft|nftables|firewall-cmd|firewalld)\b", text)
        self.assertEqual(hits, [])
        self.assertNotIn("root@", text)
        self.assertNotIn("/root", text)


if __name__ == "__main__":
    unittest.main()
