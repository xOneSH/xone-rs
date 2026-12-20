"""ci/publish.sh verifies dist/ (sha256sum -c, minisign -V with the one pinned release key), refuses
anything that does not verify, and uploads dist/ unchanged. No key is made here: the bad-signature
case uses minisign's published signature of another file (ci/fixtures/minisign), and the upload-plan
case uses a stub `minisign` on PATH that only records its arguments."""
import hashlib, json, os, shutil, subprocess, tempfile, unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "ci/publish.sh"
VECTOR_SIG = ROOT / "ci/fixtures/minisign/minisign-0.12.tar.gz.minisig"
VECTOR_PUB = "RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3"
FILES = [
    "xone-0.2.11-linux-x86_64-musl.tar.gz",
    "xone-0.2.11-linux-aarch64-musl.tar.gz",
    "xone-rs-v0.2.11-linux-amd64",
    "xone-rs-v0.2.11-linux-arm64",
    "xone-0.2.11.cdx.json",
    "xone-0.2.11.cbom.json",
    "xone-0.2.11.provenance.json",
]


PUBLIC_SHA = "ab" * 20
KEY = "xone-release-2026-v1.minisign.pub"   # the pinned release key file (id 0284F88EE0FDBA19); the default signer
VECTOR_ID = "E7620F1842B4E81F"             # key id of VECTOR_PUB and of the vector signature
REAL_ID = "0284F88EE0FDBA19"


def signature(commit=PUBLIC_SHA, version="0.2.11") -> str:
    """A signature file with the vector key id and a trusted comment that names `commit` (a stub minisign
    accepts it; real minisign does not, and the key id is read from it)."""
    lines = VECTOR_SIG.read_text().splitlines()
    return "\n".join([lines[0], lines[1], f"trusted comment: xone v{version} commit {commit} file:SHA256SUMS", lines[3]]) + "\n"


def provenance(commit=PUBLIC_SHA, tag="v0.2.11", dep=None) -> bytes:
    return json.dumps({
        "predicate": {"buildDefinition": {"resolvedDependencies": [
            {"uri": f"git+https://github.com/xOneSH/xone-rs@{tag}", "digest": {"gitCommit": dep or commit}}]}},
        "xone:commit": commit, "xone:tag": tag}).encode()


def tree(d: Path) -> dict:
    return {p.relative_to(d).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in sorted(d.rglob("*")) if p.is_file()}


class Publish(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        self.dist = self.dir / "dist"
        self.dist.mkdir()
        for f in FILES:
            (self.dist / f).write_bytes(b"fake " + f.encode() + b"\n")
        (self.dist / "xone-0.2.11.provenance.json").write_bytes(provenance())
        sums = subprocess.check_output(["sha256sum", *FILES], cwd=self.dist, text=True)
        (self.dist / "SHA256SUMS").write_text(sums)
        (self.dist / "SHA256SUMS.minisig").write_text(signature())
        # publish.sh pins keys/xone-release-2026-v1.minisign.pub relative to itself, so run a copy in a
        # throwaway repo whose pinned key file holds the vector key.
        self.repo = self.dir / "repo"
        (self.repo / "ci").mkdir(parents=True)
        shutil.copy(SCRIPT, self.repo / "ci/publish.sh")
        shutil.copy(ROOT / "ci/key-id.py", self.repo / "ci/key-id.py")
        (self.repo / "keys").mkdir()
        self.pinned = self.repo / "keys" / KEY
        self.pinned.write_text(f"untrusted comment: test vector\n{VECTOR_PUB}\n")
        subprocess.run(["git", "init", "-q", str(self.repo)], check=True)
        subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q",
                        "--allow-empty", "-m", "t"], cwd=self.repo, check=True)
        self.env = dict(os.environ)
        self.env["XONE_DIST"] = str(self.dist)
        self.env["XONE_MINISIGN_PUBKEY"] = VECTOR_PUB
        self.env["XONE_PUBLISH_KEY_ID"] = VECTOR_ID   # the vector key stands in for the pinned release key
        # A leaked host credential must not make a dry run talk to the network.
        for k in ("R2_ACCESS_KEY_ID", "R2_SECRET_ACCESS_KEY", "R2_BUCKET", "R2_ENDPOINT",
                  "DOCKERHUB_TOKEN", "DOCKERHUB_USERNAME", "CLOUDFLARE_API_TOKEN", "XONE_UNSIGNED"):
            self.env.pop(k, None)

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def stub_minisign(self, rc=0):
        """A stand-in that records its arguments; it verifies nothing."""
        b = self.dir / "bin"
        b.mkdir(exist_ok=True)
        s = b / "minisign"
        s.write_text(f'#!/bin/sh\nprintf "%s\\n" "$@" > "{self.dir}/minisign.args"\nexit {rc}\n')
        s.chmod(0o755)
        env = dict(self.env)
        env["PATH"] = f"{b}:{env['PATH']}"
        return env

    def run_pub(self, *args, env=None):
        return subprocess.run(["bash", "ci/publish.sh", *args], cwd=self.repo, capture_output=True, text=True,
                              env=env or self.env)

    def test_verified_dist_is_uploaded_unchanged(self):
        before = tree(self.dist)
        r = self.run_pub("v0.2.11", "--dry-run", env=self.stub_minisign())
        self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
        self.assertEqual(tree(self.dist), before, "publish.sh changed dist/")
        args = (self.dir / "minisign.args").read_text().split("\n")
        self.assertEqual(args[:3], ["-V", "-q", "-p"])
        self.assertEqual(args[3], "keys/" + KEY)
        self.assertIn(str(self.dist / "SHA256SUMS"), args)
        self.assertIn(str(self.dist / "SHA256SUMS.minisig"), args)
        for f in [*FILES, "SHA256SUMS", "SHA256SUMS.minisig", "latest.json"]:
            self.assertIn(f"xone/v0.2.11/{f}\n", r.stdout)
        self.assertNotIn("SHA256SUMS.sig\n", r.stdout)
        self.assertIn("dry-run: skip R2 upload", r.stdout)
        self.assertIn("dry-run: skip docker buildx", r.stdout)
        # the image revision is the public commit of the provenance, never the HEAD of the checkout
        head = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=self.repo, text=True).strip()
        self.assertIn(f"org.opencontainers.image.revision={PUBLIC_SHA} ", r.stdout)
        self.assertNotIn(head, r.stdout + r.stderr)
        self.assertIn("-t docker.io/xonesh/xone:0.2.11 -t docker.io/xonesh/xone:latest --push", r.stdout)

    def test_prerelease_gets_no_latest_and_no_commit_tag(self):
        (self.dist / "xone-0.2.11-rc.1.cbom.json").write_bytes(b"fake cbom\n")
        (self.dist / "xone-0.2.11-rc.1.provenance.json").write_bytes(provenance(tag="v0.2.11-rc.1"))
        sums = subprocess.check_output(["sha256sum", *FILES, "xone-0.2.11-rc.1.cbom.json", "xone-0.2.11-rc.1.provenance.json"], cwd=self.dist, text=True)
        (self.dist / "SHA256SUMS").write_text(sums)
        r = self.run_pub("v0.2.11-rc.1", "--dry-run", env=self.stub_minisign())
        self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
        line = next(l for l in r.stdout.splitlines() if "skip docker buildx" in l)
        tags = [a for a in line.split() if a.startswith("docker.io/xonesh/xone:")]
        self.assertEqual(tags, ["docker.io/xonesh/xone:0.2.11-rc.1"])

    def docker_line(self, r):
        return next(l for l in r.stdout.splitlines() if "skip docker buildx" in l)

    def test_amd64_only_image_does_not_move_latest(self):
        env = self.stub_minisign(); env["XONE_DOCKER_PLATFORMS"] = "linux/amd64"
        r = self.run_pub("v0.2.11", "--dry-run", env=env)
        self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
        line = self.docker_line(r)
        self.assertIn("--platform linux/amd64 ", line)
        self.assertEqual([a for a in line.split() if a.startswith("docker.io/xonesh/xone:")], ["docker.io/xonesh/xone:0.2.11"])
        self.assertIn("xone:latest is not moved", r.stdout)

    def test_latest_can_be_switched_off_for_a_two_platform_image(self):
        env = self.stub_minisign(); env["XONE_DOCKER_LATEST"] = "0"
        r = self.run_pub("v0.2.11", "--dry-run", env=env)
        self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
        self.assertEqual([a for a in self.docker_line(r).split() if a.startswith("docker.io/xonesh/xone:")], ["docker.io/xonesh/xone:0.2.11"])

    def test_bad_docker_settings_refused(self):
        for k, v in (("XONE_DOCKER_PLATFORMS", "linux/arm64"), ("XONE_DOCKER_PLATFORMS", "linux/amd64,linux/s390x"),
                     ("XONE_DOCKER_LATEST", "yes")):
            env = self.stub_minisign(); env[k] = v
            r = self.run_pub("v0.2.11", "--dry-run", env=env)
            self.assertNotEqual(r.returncode, 0, f"{k}={v} was accepted")

    def real_keys(self):
        for f in ("xone-release-2026-v1.minisign.pub", "xone-release.minisign.pub", "xone-release.minisign.backup.pub"):
            shutil.copy(ROOT / "keys" / f, self.repo / "keys" / f)

    def test_the_key_is_chosen_by_id_not_by_file_name(self):
        # the vector key sits in the second pinned file; the real 0284 key is in the first. The id picks the file.
        self.real_keys()
        (self.repo / "keys/xone-release.minisign.pub").write_text(f"untrusted comment: vector\n{VECTOR_PUB}\n")
        env = self.stub_minisign(); env.pop("XONE_MINISIGN_PUBKEY")
        r = self.run_pub("v0.2.11", "--dry-run", env=env)
        self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
        self.assertEqual((self.dir / "minisign.args").read_text().split("\n")[:4], ["-V", "-q", "-p", "keys/xone-release.minisign.pub"])
        env["XONE_PUBLISH_KEY_ID"] = REAL_ID
        r = self.run_pub("v0.2.11", "--dry-run", env=env)
        self.assertNotEqual(r.returncode, 0)            # the signature file is by the vector key, not by 0284
        self.assertIn(f"it is by key {VECTOR_ID}, not {REAL_ID}", r.stderr)

    def test_default_id_is_0284_only(self):
        # the default pins 0284F88EE0FDBA19: a file with another id in its place is not accepted
        env = self.stub_minisign(); env.pop("XONE_PUBLISH_KEY_ID")
        r = self.run_pub("v0.2.11", "--dry-run", env=env)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn(f"no pinned release key under keys/ has the key id {REAL_ID}", r.stderr)

    def test_backup_key_never_accepted(self):
        self.real_keys()
        env = self.stub_minisign(); env["XONE_PUBLISH_KEY_ID"] = "FBDFDB52E30E8421"
        r = self.run_pub("v0.2.11", "--dry-run", env=env)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("the backup key never signs", r.stderr)
        # a pinned file that is the backup key is skipped even when its id is the one asked for
        shutil.copy(ROOT / "keys/xone-release.minisign.backup.pub", self.repo / "keys/xone-release.minisign.pub")
        (self.repo / "keys" / KEY).unlink()
        env["XONE_PUBLISH_KEY_ID"] = REAL_ID
        self.assertNotEqual(self.run_pub("v0.2.11", "--dry-run", env=env).returncode, 0)

    def test_pinned_key_equal_to_the_backup_key_refused(self):
        (self.repo / "keys/xone-release.minisign.backup.pub").write_text(f"untrusted comment: backup\n{VECTOR_PUB}\n")
        r = self.run_pub("v0.2.11", "--dry-run", env=self.stub_minisign())
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("equals the backup key", r.stderr)

    def test_malformed_key_id_refused(self):
        for v in ("0284f88ee0fdba19", "0284"):
            env = self.stub_minisign(); env["XONE_PUBLISH_KEY_ID"] = v
            r = self.run_pub("v0.2.11", "--dry-run", env=env)
            self.assertNotEqual(r.returncode, 0, v)
            self.assertIn("16 upper-case hex digits", r.stderr)

    def test_a_second_signature_is_refused(self):
        (self.dist / "SHA256SUMS.v2.minisig").write_text("x\n")
        r = self.run_pub("v0.2.11", "--dry-run", env=self.stub_minisign())
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("signed by one pinned key only", r.stderr)

    @unittest.skipUnless(shutil.which("minisign"), "minisign is not installed")
    def test_signature_by_another_key_than_0284_refused(self):
        # real pinned files and the default id; the signature file is by the vector key (a non-0284 key)
        self.real_keys()
        env = dict(self.env); env.pop("XONE_MINISIGN_PUBKEY"); env.pop("XONE_PUBLISH_KEY_ID")
        r = self.run_pub("v0.2.11", "--dry-run", env=env)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn(f"it is by key {VECTOR_ID}, not {REAL_ID}", r.stderr)

    @unittest.skipUnless(shutil.which("minisign"), "minisign is not installed")
    def test_real_minisign_refuses_a_signature_that_does_not_match(self):
        # the signature carries the right key id but is minisign's signature of another file
        r = self.run_pub("v0.2.11", "--dry-run")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("does not verify with the pinned release key", r.stderr)

    def test_the_default_key_is_the_real_0284_key(self):
        out = subprocess.check_output(["python3", "-I", str(ROOT / "ci/key-id.py"), "pub", str(ROOT / "keys" / KEY)], text=True).strip()
        self.assertEqual(out, REAL_ID)

    def test_provenance_must_be_listed_and_consistent(self):
        sums = (self.dist / "SHA256SUMS").read_text()
        (self.dist / "SHA256SUMS").write_text("".join(l for l in sums.splitlines(True) if "provenance" not in l))
        r = self.run_pub("v0.2.11", "--dry-run", env=self.stub_minisign())
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("does not list xone-0.2.11.provenance.json", r.stderr)
        for body in (provenance(dep="cd" * 20), provenance(tag="v0.2.12"), provenance(commit="ab" * 19),
                     provenance(commit="AB" * 20), b"not json"):
            (self.dist / "xone-0.2.11.provenance.json").write_bytes(body)
            (self.dist / "SHA256SUMS").write_text(subprocess.check_output(["sha256sum", *FILES], cwd=self.dist, text=True))
            r = self.run_pub("v0.2.11", "--dry-run", env=self.stub_minisign())
            self.assertNotEqual(r.returncode, 0, body)
            self.assertIn("no consistent 40-hex public commit", r.stderr)

    def test_public_sha_must_match_the_provenance(self):
        env = self.stub_minisign(); env["XONE_PUBLIC_SHA"] = "cd" * 20
        r = self.run_pub("v0.2.11", "--dry-run", env=env)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("XONE_PUBLIC_SHA differs", r.stderr)

    def test_trusted_comment_must_name_the_provenance_commit(self):
        for text in (signature(commit="cd" * 20), signature().replace("trusted comment: xone v0.2.11 commit " + PUBLIC_SHA + " file:SHA256SUMS", "trusted comment: xone v0.2.11 file:SHA256SUMS")):
            (self.dist / "SHA256SUMS.minisig").write_text(text)
            r = self.run_pub("v0.2.11", "--dry-run", env=self.stub_minisign())
            self.assertNotEqual(r.returncode, 0)
            self.assertRegex(r.stderr, "trusted comment")
        (self.dist / "SHA256SUMS.minisig").write_text(signature())
        self.assertEqual(self.run_pub("v0.2.11", "--dry-run", env=self.stub_minisign()).returncode, 0)

    # the public-commit check: a read-only `git ls-remote` of the public repository, stubbed here
    def stub_git(self, out="", rc=0):
        env = self.stub_minisign()
        real = shutil.which("git")
        g = self.dir / "bin/git"
        g.write_text(f'#!/bin/sh\nif [ "$1" = ls-remote ]; then printf "%s\\n" "$@" > "{self.dir}/git.args"; '
                     f'cat "{self.dir}/git.out"; exit {rc}; fi\nexec {real} "$@"\n')
        g.chmod(0o755)
        (self.dir / "git.out").write_text(out)
        return env

    def run_real(self, env):
        return self.run_pub("v0.2.11", "--skip-docker", "--skip-r2", env=env)

    def test_public_commit_found_passes_and_only_reads(self):
        env = self.stub_git(f"{'12' * 20}\trefs/heads/main\n{PUBLIC_SHA}\trefs/tags/v0.2.11^{{}}\n")
        r = self.run_real(env)
        self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
        self.assertIn(f"commit {PUBLIC_SHA[:8]} is on the public repository", r.stdout)
        args = (self.dir / "git.args").read_text().split("\n")
        self.assertEqual(args[:2], ["ls-remote", "https://github.com/xOneSH/xone-rs"])
        self.assertNotIn("push", " ".join(args))

    def test_public_commit_not_found_is_refused(self):
        r = self.run_real(self.stub_git(f"{'12' * 20}\trefs/heads/main\n{'34' * 20}\trefs/tags/v0.2.10\n"))
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("is not a branch tip or tag on the public repository", r.stderr)

    def test_public_commit_network_error_and_empty_answer_are_refused(self):
        r = self.run_real(self.stub_git("", rc=128))
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("network error", r.stderr)
        r = self.run_real(self.stub_git("", rc=0))
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("no refs", r.stderr)

    def test_dry_run_does_not_touch_the_network_and_says_so(self):
        env = self.stub_git("", rc=128)
        r = self.run_pub("v0.2.11", "--dry-run", env=env)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("public-commit check", r.stdout)
        self.assertFalse((self.dir / "git.args").exists())

    # test-mode output is never published; the self-test override of the public repository is never for a publish
    def test_test_mode_marker_refused(self):
        (self.dist / "TEST-MODE-NOT-FOR-RELEASE").write_text("test mode\n")
        r = self.run_pub("v0.2.11", "--dry-run", env=self.stub_minisign())
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("test-mode build", r.stderr)

    def test_test_mode_provenance_refused(self):
        body = json.loads(provenance())
        body["xone:testMode"] = True
        (self.dist / "xone-0.2.11.provenance.json").write_text(json.dumps(body))
        (self.dist / "SHA256SUMS").write_text(subprocess.check_output(["sha256sum", *FILES], cwd=self.dist, text=True))
        r = self.run_pub("v0.2.11", "--dry-run", env=self.stub_minisign())
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("from a test-mode build", r.stderr)

    def test_test_mode_provenance_key_present_at_all_refused(self):
        for value in (True, False, 0, 1, None, "false", ""):
            body = json.loads(provenance())
            body["xone:testMode"] = value
            (self.dist / "xone-0.2.11.provenance.json").write_text(json.dumps(body))
            (self.dist / "SHA256SUMS").write_text(subprocess.check_output(["sha256sum", *FILES], cwd=self.dist, text=True))
            r = self.run_pub("v0.2.11", "--dry-run", env=self.stub_minisign())
            self.assertNotEqual(r.returncode, 0, repr(value))
            self.assertIn("from a test-mode build", r.stderr, repr(value))

    def test_public_repo_override_needs_selftest_and_no_upload(self):
        env = self.stub_minisign(); env["XONE_PUBLIC_REPO_URL"] = "file:///nonexistent"
        for args in (("--skip-r2", "--skip-docker"), ("--dry-run",), ()):
            r = self.run_pub("v0.2.11", *args, env=env)
            self.assertNotEqual(r.returncode, 0, args)
            self.assertIn("self-test override", r.stderr)
        env["XONE_PUBLISH_SELFTEST"] = "1"
        for args in (("--skip-r2",), ("--skip-docker",), ("--dry-run", "--skip-r2", "--skip-docker")):
            r = self.run_pub("v0.2.11", *args, env=env)
            if "--dry-run" in args:
                self.assertEqual(r.returncode, 0)   # dry run: the override is accepted and the check is not made
            else:
                self.assertNotEqual(r.returncode, 0, args)
                self.assertIn("self-test override", r.stderr)

    def local_public_repo(self):
        """A local bare repository with one commit on main: stands in for the public repository."""
        bare = self.dir / "bare.git"
        work = self.dir / "work"
        g = ["git", "-c", "user.name=t", "-c", "user.email=t@t", "-c", "init.defaultBranch=main"]
        subprocess.run([*g, "init", "-q", str(work)], check=True)
        subprocess.run([*g, "commit", "-q", "--allow-empty", "-m", "x"], cwd=work, check=True)
        subprocess.run([*g, "clone", "-q", "--bare", str(work), str(bare)], check=True)
        return bare, subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=work, text=True).strip()

    def set_commit(self, c):
        (self.dist / "xone-0.2.11.provenance.json").write_bytes(provenance(commit=c))
        (self.dist / "SHA256SUMS").write_text(subprocess.check_output(["sha256sum", *FILES], cwd=self.dist, text=True))
        (self.dist / "SHA256SUMS.minisig").write_text(signature(commit=c))

    def test_real_ls_remote_of_a_local_public_repo_found_and_missing(self):
        bare, c = self.local_public_repo()
        env = self.stub_minisign(); env["XONE_PUBLISH_SELFTEST"] = "1"; env["XONE_PUBLIC_REPO_URL"] = f"file://{bare}"
        self.set_commit(c)
        r = self.run_pub("v0.2.11", "--skip-r2", "--skip-docker", env=env)
        self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
        self.assertIn("is on the public repository", r.stdout)
        self.set_commit("ab" * 20)
        r = self.run_pub("v0.2.11", "--skip-r2", "--skip-docker", env=env)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("is not a branch tip or tag on the public repository", r.stderr)
        env["XONE_PUBLIC_REPO_URL"] = "file:///nonexistent/public.git"
        r = self.run_pub("v0.2.11", "--skip-r2", "--skip-docker", env=env)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("network error", r.stderr)

    def test_ambient_git_config_cannot_redirect_the_public_read(self):
        # a hostile insteadOf in the global config, and the same through the environment, point the public URL
        # at a local repository that has the commit: the read must ignore both and refuse
        bare, c = self.local_public_repo()
        self.set_commit(c)
        cfg = self.dir / "hostile.gitconfig"
        cfg.write_text(f'[url "{bare}"]\n\tinsteadOf = https://github.com/xOneSH/xone-rs\n')
        probe = subprocess.run(["git", "ls-remote", "https://github.com/xOneSH/xone-rs", "refs/heads/*"], capture_output=True,
                               text=True, env={**os.environ, "GIT_CONFIG_GLOBAL": str(cfg)}, cwd=self.dir)
        self.assertIn(c, probe.stdout, "the hostile config must be effective for this test to mean anything")
        for extra in ({"GIT_CONFIG_GLOBAL": str(cfg)},
                      {"GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": f"url.{bare}.insteadOf",
                       "GIT_CONFIG_VALUE_0": "https://github.com/xOneSH/xone-rs"}):
            env = self.stub_minisign(); env.update(extra)
            r = self.run_pub("v0.2.11", "--skip-r2", "--skip-docker", env=env)
            self.assertNotEqual(r.returncode, 0, extra)
            self.assertNotIn("is on the public repository", r.stdout)
            self.assertIn("public repository", r.stderr)

    def test_workflow_never_moves_latest_for_an_image_without_arm64(self):
        wf = (ROOT / ".github/workflows/docker.yml").read_text()
        self.assertIn('[[ "$platforms" == *linux/arm64* ]] || latest=false', wf)
        self.assertEqual(wf.count("          LATEST: ${{ steps.dl.outputs.latest }}"), 2)
        self.assertNotIn("          LATEST: ${{ steps.meta.outputs.latest }}", wf)

    def test_tampered_file_refused(self):
        with open(self.dist / "xone-rs-v0.2.11-linux-amd64", "ab") as f:
            f.write(b"x")
        r = self.run_pub("v0.2.11", "--dry-run", env=self.stub_minisign())
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("SHA256SUMS does not verify", r.stderr)

    def test_tampered_sums_line_refused(self):
        s = (self.dist / "SHA256SUMS").read_text().replace("  xone-0.2.11.cdx.json", "  ../xone-0.2.11.cdx.json")
        (self.dist / "SHA256SUMS").write_text(s)
        r = self.run_pub("v0.2.11", "--dry-run", env=self.stub_minisign())
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("is not a plain file name", r.stderr)

    @unittest.skipUnless(shutil.which("minisign"), "minisign is not installed")
    def test_bad_signature_refused(self):
        before = tree(self.dist)
        r = self.run_pub("v0.2.11", "--dry-run")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("SHA256SUMS.minisig does not verify with the pinned release key", r.stderr)
        self.assertEqual(tree(self.dist), before)

    def test_stub_reporting_failure_refused(self):
        r = self.run_pub("v0.2.11", "--dry-run", env=self.stub_minisign(rc=1))
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("does not verify with the pinned release key", r.stderr)

    def test_missing_signature_refused(self):
        (self.dist / "SHA256SUMS.minisig").unlink()
        r = self.run_pub("v0.2.11", "--dry-run", env=self.stub_minisign())
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("SHA256SUMS.minisig does not verify: it is missing", r.stderr)

    def test_unsigned_is_not_an_option(self):
        (self.dist / "SHA256SUMS.minisig").unlink()
        env = self.stub_minisign()
        env["XONE_UNSIGNED"] = "1"
        r = self.run_pub("v0.2.11", "--dry-run", env=env)
        self.assertNotEqual(r.returncode, 0)

    def test_a_different_env_key_refused(self):
        env = self.stub_minisign()
        env["XONE_MINISIGN_PUBKEY"] = "RWSxX5McpjbosBVDqOjM9zU7uC1KVLs0K0QAZVGYrysa+EcgGOkVrg70"
        r = self.run_pub("v0.2.11", "--dry-run", env=env)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("differs from the pinned", r.stderr)

    def test_no_pinned_key_refused(self):
        self.pinned.unlink()
        env = self.stub_minisign()
        env.pop("XONE_MINISIGN_PUBKEY")
        r = self.run_pub("v0.2.11", "--dry-run", env=env)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("no pinned release key under keys/", r.stderr)

    def test_dry_run_marker_refused(self):
        (self.dist / "DRY-RUN-NOT-FOR-RELEASE").write_text("dry run\n")
        r = self.run_pub("v0.2.11", "--dry-run", env=self.stub_minisign())
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("DRY-RUN-NOT-FOR-RELEASE", r.stderr)

    def test_missing_cbom_refused(self):
        (self.dist / "xone-0.2.11.cbom.json").unlink()
        s = "".join(l for l in (self.dist / "SHA256SUMS").read_text().splitlines(True) if "cbom" not in l)
        (self.dist / "SHA256SUMS").write_text(s)
        r = self.run_pub("v0.2.11", "--dry-run", env=self.stub_minisign())
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("SHA256SUMS does not list xone-0.2.11.cbom.json", r.stderr)

    def test_cbom_not_in_sums_refused(self):
        s = "".join(l for l in (self.dist / "SHA256SUMS").read_text().splitlines(True) if "cbom" not in l)
        (self.dist / "SHA256SUMS").write_text(s)
        r = self.run_pub("v0.2.11", "--dry-run", env=self.stub_minisign())
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("SHA256SUMS does not list xone-0.2.11.cbom.json", r.stderr)

    def test_missing_sums_refused(self):
        (self.dist / "SHA256SUMS").unlink()
        r = self.run_pub("v0.2.11", "--dry-run", env=self.stub_minisign())
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("SHA256SUMS does not verify", r.stderr)

    def test_dry_run_does_not_need_credentials(self):
        r = self.run_pub("v0.2.11", "--dry-run", "--skip-docker", "--skip-r2", env=self.stub_minisign())
        self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
        self.assertNotIn("R2_ACCESS_KEY_ID is not set", r.stderr)

    def test_bad_version_rejected(self):
        r = self.run_pub("nightly", "--dry-run")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("is not vMAJOR.MINOR.PATCH", r.stderr)


if __name__ == "__main__":
    unittest.main()
