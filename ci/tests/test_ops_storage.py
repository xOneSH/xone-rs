import importlib.util
import json
import os
import tempfile
import unittest
from pathlib import Path

spec = importlib.util.spec_from_file_location("xs", Path(__file__).resolve().parents[2] / "ops/tools/xone-storage.py")
xs = importlib.util.module_from_spec(spec)
spec.loader.exec_module(xs)

LVS = json.dumps({"report": [{"lv": [
    {"lv_name": "data", "vg_name": "vg0", "lv_path": "/dev/vg0/data", "lv_dm_path": "/dev/mapper/vg0-data"},
    {"lv_name": "root", "vg_name": "vg0", "lv_path": "/dev/vg0/root", "lv_dm_path": "/dev/mapper/vg0-root"}]}]})
VGS = lambda free: json.dumps({"report": [{"vg": [{"vg_name": "vg0", "vg_free": f"{free}B"}]}]})


class Chown(unittest.TestCase):
    def test_refuses_broad_and_active(self):
        for p in ("/", "/var", "/data"):
            with self.assertRaises(ValueError):
                xs.chown_plan(p)
        with tempfile.TemporaryDirectory() as d:
            os.mkdir(os.path.join(d, "safety"))
            with self.assertRaises(ValueError):
                xs.chown_plan(d)

    def test_plain_and_rootless(self):
        with tempfile.TemporaryDirectory() as d:
            r, h, cmds = xs.chown_plan(d)
            self.assertEqual(h, 10001)
            self.assertEqual(len(cmds), 2)
            self.assertNotIn("-R", cmds[0])
            _, h, _ = xs.chown_plan(d, rootless="bob", subuid_text="bob:100000:65536")
            self.assertEqual(h, 110000)
            with self.assertRaises(ValueError):
                xs.chown_plan(d, rootless="eve", subuid_text="bob:100000:65536")


class Lvm(unittest.TestCase):
    def test_plan_grows_only(self):
        cmds = xs.lvm_plan("/dev/mapper/vg0-data", "ext4", "/data", LVS, VGS(50 * 2**30), 20)
        t = "\n".join(cmds)
        self.assertIn("lvextend -L +20G vg0/data", t)
        self.assertIn("resize2fs", t)
        for bad in ("lvreduce", "mkfs", "lvremove"):
            self.assertNotIn(bad, t)

    def test_stops_when_ambiguous_or_short(self):
        with self.assertRaises(ValueError):
            xs.lvm_plan("/dev/sdb1", "ext4", "/data", LVS, VGS(50 * 2**30), 20)
        with self.assertRaises(ValueError):
            xs.lvm_plan("/dev/mapper/vg0-data", "ext4", "/data", LVS, VGS(2**30), 20)
        with self.assertRaises(ValueError):
            xs.lvm_plan("/dev/mapper/vg0-data", "btrfs", "/data", LVS, VGS(50 * 2**30), 20)


if __name__ == "__main__":
    unittest.main()
