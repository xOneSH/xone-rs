//! A temp-datadir sandbox for process tests of the xone binary. Each sandbox is a fresh
//! temp root with its own datadir, HOME and TMPDIR, and a PATH that holds only the sandbox `bin/`
//! directory: `bin/` links the plain tools a test allows and stubs every system-changing command
//! (systemctl, iptables, sudo, ...), which records its call and fails. The binary runs with an
//! empty environment apart from those variables, so no state is shared with the host or with
//! another test, and the root is removed when the sandbox is dropped. No network is used.
//!
//! ```ignore
//! mod sandbox;
//! let sb = sandbox::Sandbox::new();
//! sb.tool("minisign", "exit 1\n");
//! let out = sb.xone(&["upgrade", "status", "--datadir", sb.datadir_str()]);
//! assert!(sb.forbidden_calls().is_empty());
//! ```

#![allow(dead_code, reason = "each test file uses a part of the sandbox")]

use std::{
    ffi::OsStr,
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Command, Output},
};

/// Plain tools a test may put on the sandbox PATH with [`Sandbox::link`].
pub const TOOLS: &[&str] = &[
    "cat",
    "cut",
    "head",
    "printf",
    "sed",
    "sh",
    "sha256sum",
    "sort",
    "tail",
    "tr",
];

/// Commands that change the host or reach the network: stubbed, recorded and failed.
pub const FORBIDDEN: &[&str] = &[
    "apt-get",
    "curl",
    "docker",
    "ip6tables",
    "iptables",
    "nft",
    "service",
    "ssh",
    "sudo",
    "systemctl",
    "ufw",
    "wget",
];

/// The exit code of a forbidden-command stub.
pub const FORBIDDEN_EXIT: i32 = 97;

pub struct Sandbox {
    dir: tempfile::TempDir,
    pub root: PathBuf,
    pub datadir: PathBuf,
    pub home: PathBuf,
    pub tmp: PathBuf,
    pub bin: PathBuf,
}

impl Default for Sandbox {
    fn default() -> Self {
        Self::new()
    }
}

impl Sandbox {
    /// A new sandbox with [`TOOLS`] linked and [`FORBIDDEN`] stubbed. The datadir path is not
    /// created: a command that needs it creates it.
    pub fn new() -> Self {
        let dir = tempfile::Builder::new()
            .prefix("xone-sandbox-")
            .tempdir()
            .expect("temp root");
        let root = dir.path().canonicalize().expect("canonical temp root");
        let (datadir, home, tmp, bin) = (
            root.join("datadir"),
            root.join("home"),
            root.join("tmp"),
            root.join("bin"),
        );
        for d in [&home, &tmp, &bin] {
            fs::create_dir(d).expect("sandbox directory");
        }
        let sb = Self {
            dir,
            root,
            datadir,
            home,
            tmp,
            bin,
        };
        sb.link(TOOLS);
        let log = sb.root.join("forbidden.log");
        for t in FORBIDDEN {
            sb.tool(
                t,
                &format!(
                    "printf '%s\\n' \"{t} $*\" >> '{}'\nexit {FORBIDDEN_EXIT}\n",
                    log.display()
                ),
            );
        }
        sb
    }

    pub fn datadir_str(&self) -> &str {
        self.datadir.to_str().expect("UTF-8 temp path")
    }

    /// Links each host tool of `names` that the host has into `bin/`.
    pub fn link(&self, names: &[&str]) {
        let path = std::env::var_os("PATH").unwrap_or_default();
        for name in names {
            let found = std::env::split_paths(&path)
                .map(|d| d.join(name))
                .find(|p| p.is_file());
            if let Some(real) = found {
                let at = self.bin.join(name);
                let _ = fs::remove_file(&at);
                std::os::unix::fs::symlink(real, at).expect("link a tool");
            }
        }
    }

    /// Puts a `/bin/sh` script named `name` with `body` on the sandbox PATH (over a linked tool).
    pub fn tool(&self, name: &str, body: &str) -> PathBuf {
        let p = self.bin.join(name);
        let _ = fs::remove_file(&p);
        fs::write(&p, format!("#!/bin/sh\n{body}")).expect("write a tool");
        fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).expect("chmod a tool");
        p
    }

    /// Takes `name` off the sandbox PATH.
    pub fn remove_tool(&self, name: &str) {
        let _ = fs::remove_file(self.bin.join(name));
    }

    /// Runs the xone binary with `args`, from the sandbox root, with PATH, HOME and TMPDIR of the
    /// sandbox and no other environment variable.
    pub fn xone<S: AsRef<OsStr>>(&self, args: &[S]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_xone"))
            .args(args)
            .env_clear()
            .env("PATH", &self.bin)
            .env("HOME", &self.home)
            .env("TMPDIR", &self.tmp)
            .env("LC_ALL", "C")
            .current_dir(&self.root)
            .output()
            .expect("run xone")
    }

    /// The calls of the forbidden-command stubs, one per line.
    pub fn forbidden_calls(&self) -> Vec<String> {
        fs::read_to_string(self.root.join("forbidden.log"))
            .map(|t| t.lines().map(str::to_owned).collect())
            .unwrap_or_default()
    }

    /// Whether `p` is inside the sandbox root.
    pub fn holds(&self, p: &Path) -> bool {
        p.starts_with(&self.root)
    }

    /// The temp root, kept alive as long as the sandbox.
    pub fn path(&self) -> &Path {
        self.dir.path()
    }
}

/// Stdout and stderr of `o` for an assertion message.
pub fn text(o: &Output) -> String {
    format!(
        "status {:?}\nstdout: {}\nstderr: {}",
        o.status.code(),
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}
