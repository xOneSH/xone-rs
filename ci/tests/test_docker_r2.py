"""The R2 step of .github/workflows/docker.yml hands ci/publish.sh the full signed release: every file
SHA256SUMS lists plus the release signatures, downloaded unchanged into its own directory. The step's
`run:` script is taken from the workflow text and run locally with a stub `gh` (it copies release
assets from a temp directory) and a ci/publish.sh wrapper that adds --dry-run, so nothing touches
the network. No key is made: the pass path uses a stub `minisign`, the bad-signature path uses
minisign's published signature of another file (ci/fixtures/minisign)."""
import hashlib, json, os, shutil, subprocess, tempfile, textwrap, unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / ".github/workflows/docker.yml"
PUBLISH = ROOT / "ci/publish.sh"
VECTOR_SIG = ROOT / "ci/fixtures/minisign/minisign-0.12.tar.gz.minisig"
VECTOR_PUB = "RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3"
STEP = "- name: Upload the signed release to R2"
FILES = [
    "xone-0.2.11-linux-x86_64-musl.tar.gz",
    "xone-0.2.11-linux-aarch64-musl.tar.gz",
    "xone-rs-v0.2.11-linux-amd64",
    "xone-rs-v0.2.11-linux-arm64",
    "xone_0.2.11_amd64.deb",
    "xone-0.2.11.cdx.json",
    "xone-0.2.11.cbom.json",
    "xone-0.2.11.provenance.json",
]

GH_STUB = r'''#!/usr/bin/env python3
import shutil, sys
from pathlib import Path
a = sys.argv[1:]
open(sys.argv[0] + ".log", "a").write(" ".join(a) + "\n")
assert a[:2] == ["release", "download"], a
d, pats, i = None, [], 3
while i < len(a):
    if a[i] == "--dir": d = Path(a[i + 1]); i += 2
    elif a[i] == "--pattern": pats.append(a[i + 1]); i += 2
    elif a[i] == "--repo": i += 2
    else: sys.exit(f"stub gh: unexpected {a[i]}")
assets = Path(__file__).parent.parent / "assets"
hit = [p for p in pats if (assets / p).is_file()]
if not hit:
    sys.exit("no assets match the file pattern")
d.mkdir(parents=True, exist_ok=True)
for p in hit:
    shutil.copy(assets / p, d / p)
'''


def step_script() -> str:
    lines = WORKFLOW.read_text().splitlines()
    i = next(n for n, l in enumerate(lines) if l.strip() == STEP)
    j = next(n for n in range(i, len(lines)) if lines[n].strip() == "run: |")
    indent = len(lines[j]) - len(lines[j].lstrip())
    body = []
    for l in lines[j + 1:]:
        if l.strip() and len(l) - len(l.lstrip()) <= indent:
            break
        body.append(l)
    return textwrap.dedent("\n".join(body)) + "\n"


def tree(d: Path) -> dict:
    return {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(d.iterdir()) if p.is_file()}


class DockerR2Step(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        self.assets = self.dir / "assets"
        self.assets.mkdir()
        for f in FILES:
            (self.assets / f).write_bytes(b"fake " + f.encode() + b"\n")
        (self.assets / "xone-0.2.11.provenance.json").write_text(json.dumps({
            "predicate": {"buildDefinition": {"resolvedDependencies": [
                {"uri": "git+https://github.com/xOneSH/xone-rs@v0.2.11", "digest": {"gitCommit": "ab" * 20}}]}},
            "xone:commit": "ab" * 20, "xone:tag": "v0.2.11"}))
        # a release asset that SHA256SUMS does not list is not fetched
        (self.assets / "notes.txt").write_text("not in SHA256SUMS\n")
        sums = subprocess.check_output(["sha256sum", *FILES], cwd=self.assets, text=True)
        (self.assets / "SHA256SUMS").write_text(sums)
        sig = VECTOR_SIG.read_text().splitlines()
        (self.assets / "SHA256SUMS.minisig").write_text("\n".join(
            [sig[0], sig[1], "trusted comment: xone v0.2.11 commit " + "ab" * 20 + " file:SHA256SUMS", sig[3]]) + "\n")
        b = self.dir / "bin"
        b.mkdir()
        (b / "gh").write_text(GH_STUB)
        (b / "gh").chmod(0o755)
        # the step runs `ci/publish.sh` from its working directory: point that at the real script, dry run
        work = self.dir / "work"
        (work / "ci").mkdir(parents=True)
        # publish.sh pins keys/xone-release-2026-v1.minisign.pub relative to itself: run a copy in a
        # throwaway repo whose pinned key file holds the vector key.
        repo = self.dir / "repo"
        (repo / "ci").mkdir(parents=True)
        shutil.copy(PUBLISH, repo / "ci/publish.sh")
        shutil.copy(ROOT / "ci/key-id.py", repo / "ci/key-id.py")
        (repo / "keys").mkdir()
        self.pinned = repo / "keys/xone-release-2026-v1.minisign.pub"
        self.pinned.write_text(f"untrusted comment: test vector\n{VECTOR_PUB}\n")
        subprocess.run(["git", "init", "-q", str(repo)], check=True)
        subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q",
                        "--allow-empty", "-m", "t"], cwd=repo, check=True)
        (work / "ci/publish.sh").write_text(
            f'#!/bin/sh\nprintf "%s\\n" "$@" > "{self.dir}/publish.args"\n'
            f'echo "XONE_DIST=$XONE_DIST" >> "{self.dir}/publish.args"\ncd "{repo}" && exec bash ci/publish.sh "$@" --dry-run\n')
        (work / "ci/publish.sh").chmod(0o755)
        self.work = work
        self.runner_temp = self.dir / "runner-temp"
        self.runner_temp.mkdir()
        self.env = {k: v for k, v in os.environ.items()
                    if k not in ("R2_ACCESS_KEY_ID", "R2_BUCKET", "R2_ENDPOINT", "DOCKERHUB_TOKEN",
                                 "DOCKERHUB_USERNAME", "CLOUDFLARE_API_TOKEN", "XONE_DIST", "GH_TOKEN")}
        self.env.update({
            "PATH": f"{b}:{os.environ['PATH']}",
            "TAG": "v0.2.11",
            "GITHUB_REPOSITORY": "owner/repo",
            "RUNNER_TEMP": str(self.runner_temp),
            "R2_SECRET_ACCESS_KEY": "placeholder-not-a-credential",
            "XONE_MINISIGN_PUBKEY": VECTOR_PUB,
            "XONE_PUBLISH_KEY_ID": "E7620F1842B4E81F",   # the vector key stands in for the pinned release key
        })

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def stub_minisign(self, body="exit 0\n"):
        s = self.dir / "bin/minisign"
        s.write_text("#!/bin/sh\n" + body)
        s.chmod(0o755)

    def run_step(self):
        return subprocess.run(["bash", "-e", "-o", "pipefail", "-c", step_script()], cwd=self.work,
                              capture_output=True, text=True, env=self.env)

    def test_full_signed_release_is_fetched_and_handed_over_unchanged(self):
        self.stub_minisign()
        r = self.run_step()
        self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
        r2dist = self.runner_temp / "r2-dist"
        expect = {k: v for k, v in tree(self.assets).items() if k != "notes.txt"}
        self.assertEqual(tree(r2dist), expect, "fetched set differs from SHA256SUMS + signature")
        args = (self.dir / "publish.args").read_text().splitlines()
        self.assertEqual(args, ["v0.2.11", "--skip-docker", f"XONE_DIST={r2dist}"])
        self.assertIn(f"SHA256SUMS and SHA256SUMS.minisig verify with key E7620F1842B4E81F ({len(FILES)} files)", r.stdout)
        for f in [*FILES, "SHA256SUMS", "SHA256SUMS.minisig", "latest.json"]:
            self.assertIn(f"xone/v0.2.11/{f}\n", r.stdout)

    def test_skips_without_r2_secret(self):
        self.env["R2_SECRET_ACCESS_KEY"] = ""
        r = self.run_step()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("skipping R2 upload", r.stdout)
        self.assertFalse((self.dir / "publish.args").exists())

    def test_missing_listed_file_stops_the_step(self):
        self.stub_minisign()
        (self.assets / "xone_0.2.11_amd64.deb").unlink()
        r = self.run_step()
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("has no xone_0.2.11_amd64.deb (listed in SHA256SUMS)", r.stderr)
        self.assertFalse((self.dir / "publish.args").exists())

    def test_missing_signature_refused(self):
        self.stub_minisign()
        (self.assets / "SHA256SUMS.minisig").unlink()
        r = self.run_step()
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("SHA256SUMS.minisig does not verify: it is missing", r.stderr)

    def test_missing_sums_stops_the_step(self):
        (self.assets / "SHA256SUMS").unlink()
        r = self.run_step()
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("has no SHA256SUMS", r.stderr)

    def test_non_plain_name_stops_before_download(self):
        s = (self.assets / "SHA256SUMS").read_text().replace("  xone-0.2.11.cdx.json", "  *.json")
        (self.assets / "SHA256SUMS").write_text(s)
        r = self.run_step()
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("not a plain file name", r.stderr)
        self.assertEqual(len((self.dir / "bin/gh.log").read_text().splitlines()), 1)

    def test_a_different_env_key_refused(self):
        self.stub_minisign()
        self.env["XONE_MINISIGN_PUBKEY"] = "RWSxX5McpjbosBVDqOjM9zU7uC1KVLs0K0QAZVGYrysa+EcgGOkVrg70"
        r = self.run_step()
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("differs from the pinned", r.stderr)

    def test_no_pinned_key_refused(self):
        self.stub_minisign()
        self.pinned.unlink()
        self.env["XONE_MINISIGN_PUBKEY"] = ""
        r = self.run_step()
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("no pinned release key under keys/", r.stderr)

    @unittest.skipUnless(shutil.which("minisign"), "minisign is not installed")
    def test_bad_signature_refused(self):
        r = self.run_step()
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("does not verify with the pinned release key", r.stderr)

    def test_tampered_file_refused(self):
        self.stub_minisign()
        with open(self.assets / "xone-rs-v0.2.11-linux-amd64", "ab") as f:
            f.write(b"x")
        r = self.run_step()
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("SHA256SUMS does not verify", r.stderr)


if __name__ == "__main__":
    unittest.main()
