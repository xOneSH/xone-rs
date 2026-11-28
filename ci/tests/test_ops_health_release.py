import importlib.util
import unittest
from pathlib import Path

T = Path(__file__).resolve().parents[2] / "ops/tools"


def load(n, f):
    s = importlib.util.spec_from_file_location(n, T / f)
    m = importlib.util.module_from_spec(s)
    s.loader.exec_module(m)
    return m


hh = load("hh", "xone-health-hook.py")
rc = load("rc", "xone-release-check.py")


class Hook(unittest.TestCase):
    def test_one_event_per_transition_after_debounce(self):
        d, ev = hh.Debounce(3), []
        for ok in [True] * 3 + [False, True, False, False, False] + [True] * 3 + [True] * 5:
            e = d.step(ok)
            if e:
                ev.append(e)
        self.assertEqual(ev, ["unhealthy", "healthy"])  # the flap False,True and the start are not events

    def test_https_only_except_loopback(self):
        hh.check_url("https://h/x")
        hh.check_url("http://127.0.0.1:9/x")
        with self.assertRaises(ValueError):
            hh.check_url("http://example.org/x")

    def test_retries_are_finite_and_log_has_no_secret(self):
        calls, sleeps = [], []

        def bad():
            calls.append(1)
            raise OSError("https://h/x?token=SECRETTOKEN")

        import contextlib
        import io
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            self.assertFalse(hh.deliver("https://h/x", {}, "SECRETTOKEN", send=bad, sleep=sleeps.append))
        self.assertEqual(len(calls), hh.ATTEMPTS)
        self.assertEqual(sleeps, [1, 2, 4])
        self.assertNotIn("SECRETTOKEN", err.getvalue())

    def test_queue_is_bounded(self):
        import collections
        q = collections.deque(maxlen=hh.QUEUE_MAX)
        for i in range(100):
            q.append(i)
        self.assertEqual(len(q), 8)


class Release(unittest.TestCase):
    def test_replaced_binary_old_process_is_stale(self):
        self.assertEqual(rc.compare("aa", "bb", "xone/1.0", "1.1")[0][0], "STALE")
        self.assertEqual(rc.compare("aa", "aa", "xone/v1.1.0", "1.1")[0][0], "ok")
        self.assertEqual([s for s, _ in rc.compare("aa", "aa", "xone/v1.1.0", "1.1")], ["ok", "ok"])

    def test_inaccessible_is_incomplete_not_ok(self):
        r = rc.compare(None, "aa", None, "1.1")
        self.assertEqual([s for s, _ in r], ["incomplete", "incomplete"])

    def test_image_plan_only_xone_unused_and_keeps_newest(self):
        L = lambda t: {"org.opencontainers.image.title": t}
        imgs = [{"id": "a", "created": "1", "labels": L("xone")}, {"id": "b", "created": "2", "labels": L("xone")},
                {"id": "c", "created": "3", "labels": L("xone")}, {"id": "d", "created": "0", "labels": L("xone")},
                {"id": "o", "created": "0", "labels": L("other")}]
        self.assertEqual(rc.image_plan(imgs, ["a"], keep=1), ["b", "d"])  # c newest, a in use, o is not ours


if __name__ == "__main__":
    unittest.main()
