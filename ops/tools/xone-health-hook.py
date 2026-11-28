#!/usr/bin/env python3
"""Opt-in health transition webhook (#725), run beside the node; it never touches block import.

  xone-health-hook.py --instance NAME --url https://host/path [--secret-file F] [--rpc http://127.0.0.1:8545]
                      [--interval 15] [--debounce 3]

Every INTERVAL seconds it asks the node's own predicate (`xone wait-ready --rpc URL`, exit 0 means ready). After
DEBOUNCE equal results in a row that differ from the last reported state it queues ONE event (healthy or unhealthy).
The queue holds at most 8 events (the oldest is dropped); each event gets 4 attempts with doubling backoff, then is
dropped. Plain http is refused except to loopback. The secret file is read at start and sent as a bearer token; it is
never logged. SIGTERM or Ctrl-C drops every pending event and exits: there is no background delivery after stop.
"""
import collections, json, signal, subprocess, sys, time, urllib.request, urllib.parse

QUEUE_MAX, ATTEMPTS = 8, 4


class Debounce:
    def __init__(self, n):
        self.n, self.state, self.run, self.last = n, None, 0, None

    def step(self, ok):
        """Returns "healthy" or "unhealthy" once per transition, else None. The first state is reported after n samples."""
        self.run = self.run + 1 if ok == self.last else 1
        self.last = ok
        if self.run >= self.n and ok != self.state:
            first = self.state is None
            self.state = ok
            if first and ok:
                return None  # starting healthy is not a transition
            return "healthy" if ok else "unhealthy"
        return None


def check_url(url):
    u = urllib.parse.urlparse(url)
    if u.scheme == "https" or (u.scheme == "http" and u.hostname in ("127.0.0.1", "localhost", "::1")):
        return url
    raise ValueError("webhook must be https (http only to loopback)")


def deliver(url, body, token, send=None, sleep=time.sleep):
    send = send or (lambda: urllib.request.urlopen(urllib.request.Request(url, json.dumps(body).encode(), {
        "content-type": "application/json", **({"authorization": "Bearer " + token} if token else {})}), timeout=5).read())
    wait = 1
    for i in range(ATTEMPTS):
        try:
            send(); return True
        except Exception:  # the error text can hold the URL; only the attempt number is logged
            print(f"xone-health-hook: delivery attempt {i + 1}/{ATTEMPTS} failed", file=sys.stderr)
            if i < ATTEMPTS - 1:
                sleep(wait); wait *= 2
    return False


def main(argv):
    o = {a[2:]: argv[i + 1] for i, a in enumerate(argv) if a.startswith("--")}
    if "instance" not in o or "url" not in o:
        print(__doc__); return 2
    try:
        url = check_url(o["url"])
    except ValueError as e:
        print("xone-health-hook:", e, file=sys.stderr); return 1
    token = open(o["secret-file"]).read().strip() if "secret-file" in o else ""
    rpc, iv = o.get("rpc", "http://127.0.0.1:8545"), float(o.get("interval", 15))
    deb, q, stop = Debounce(int(o.get("debounce", 3))), collections.deque(maxlen=QUEUE_MAX), []
    signal.signal(signal.SIGTERM, lambda *a: stop.append(1))
    try:
        while not stop:
            ok = subprocess.run(["xone", "wait-ready", "--rpc", rpc, "--timeout", "5", "--interval", "1", "--json"],
                                capture_output=True).returncode == 0
            ev = deb.step(ok)
            if ev:
                q.append({"instance": o["instance"], "event": ev, "time": int(time.time())})
            if q and not deliver(url, q[0], token):
                pass  # dropped after the finite retries; the next transition is a new event
            if q:
                q.popleft()
            for _ in range(int(iv)):
                if stop:
                    break
                time.sleep(1)
    except KeyboardInterrupt:
        pass
    return 0  # pending events die with the process


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
