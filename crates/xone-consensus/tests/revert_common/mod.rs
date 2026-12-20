//! The runner shared by the `revert_mutants_*` tests: each file lists its rows, this module checks
//! the rows and runs them.

use std::{fs, path::PathBuf, process::Command};

/// (name, file from the repo root, text that occurs once, the flip, crate, test target args,
/// test that must fail)
pub type Row = (
    &'static str,
    &'static str,
    &'static str,
    &'static str,
    &'static str,
    &'static [&'static str],
    &'static str,
);

/// Puts the original text back, also when the test panics.
struct Restore(PathBuf, String);
impl Drop for Restore {
    fn drop(&mut self) {
        fs::write(&self.0, &self.1).unwrap();
    }
}

/// Every row names text that occurs once in its file, so the slow run below does not stop at a
/// stale row. Reads the sources only; no build.
pub fn every_row_names_text_that_occurs_once(reverts: &[Row]) {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut stale = vec![];
    for (name, file, from, ..) in reverts {
        let n = fs::read_to_string(root.join(file))
            .unwrap()
            .matches(from)
            .count();
        if n != 1 {
            stale.push(format!("{name}: `{from}` occurs {n} times in {file}"));
        }
    }
    assert!(stale.is_empty(), "stale rows:\n{}", stale.join("\n"));
}

pub fn reverting_a_listed_fix_fails_its_test(reverts: &[Row]) {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    // A subdirectory: the running `cargo test` holds the lock on the main target directory.
    let target = std::env::var_os("CARGO_TARGET_DIR")
        .map_or_else(|| root.join("target"), PathBuf::from)
        .join("revert-mutants");
    let mut survivors = vec![];
    for (name, file, from, to, krate, args, test) in reverts {
        let path = root.join(file);
        let original = fs::read_to_string(&path).unwrap();
        assert_eq!(
            original.matches(from).count(),
            1,
            "`{from}` must occur once in {file}"
        );
        println!("mutating {file} (recover with: git checkout -- {file})");
        let guard = Restore(path.clone(), original.clone());
        fs::write(&path, original.replace(from, to)).unwrap();
        // krate `python3`: `args` is the unittest file and `test` the method (the ci/tests suite)
        let mut cmd = if *krate == "python3" {
            let mut c = Command::new("python3");
            c.args(["-m", "unittest", "-k", test]).args(*args);
            c
        } else {
            let mut c = Command::new(env!("CARGO"));
            c.args(["test", "--offline", "--locked", "-p", krate])
                .args(*args)
                .arg(test);
            c
        };
        let out = cmd
            .env("CARGO_TARGET_DIR", &target)
            .env("PROPTEST_DISABLE_FAILURE_PERSISTENCE", "1")
            .current_dir(&root)
            .output()
            .unwrap();
        drop(guard);
        assert_eq!(
            fs::read_to_string(&path).unwrap(),
            original,
            "{file} was not restored"
        );
        let text = String::from_utf8_lossy(&out.stdout).to_string()
            + &String::from_utf8_lossy(&out.stderr);
        // Caught: it built and the named test ran and failed (not a build error).
        let caught = !out.status.success()
            && (text.contains(&format!("{test} ... FAILED"))
                || text.contains(&format!("FAIL: {test} ")));
        println!(
            "revert `{name}` ({file}): {}  [{krate}::{test}]",
            if caught { "CAUGHT" } else { "SURVIVED" }
        );
        if !caught {
            survivors.push(format!("{name}: {text}"));
        }
    }
    assert!(
        survivors.is_empty(),
        "reverts the tests did not catch:\n{}",
        survivors.join("\n")
    );
}
