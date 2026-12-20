#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test code: a panic is the failure signal"
)]
//! The lab has one gap path: `gap_block_number`, fed with block numbers. This reads the lab
//! source and fails when a second gap function, a second subtraction of the gap length, a gap
//! read off a round, a public gap index, a public `Epoch` field, a second way to build an
//! `Epoch`, a round in `HeadView`, or a committee key that is not an `Epoch` appears.

use pq_lab_b0::LabChain;
use std::path::Path;

/// Functions with "gap" in their name that may exist, and why.
const GAP_FNS: &[(&str, &str)] = &[
    ("gap_block_number", "the one gap function"),
    (
        "send_timeout_gap_from_blocks",
        "picks the block number, then calls the one gap function",
    ),
    (
        "send_timeout_gap_in_view",
        "the lab adapter: takes a HeadView of block numbers, never a round for the gap",
    ),
    (
        "gap_index",
        "private; the slot parity of an already computed gap",
    ),
    ("gap_cases", "the vector checks"),
];

/// The ways to build an `Epoch` inside its module.
const EPOCH_FNS: &[&str] = &["of_round", "next"];

/// The body of each `struct <name>` in `flat` (code with all whitespace removed), from the
/// first `(`, `{` or `<` after the name to the first `;` or `}`.
fn struct_bodies<'a>(flat: &'a str, name: &str) -> Vec<&'a str> {
    let head = format!("struct{name}");
    flat.match_indices(&head)
        .map(|(i, _)| &flat[i + head.len()..])
        .filter(|b| b.starts_with(['(', '{', '<']))
        .map(|b| b.split([';', '}']).next().unwrap_or(""))
        .collect()
}

/// `rest` without a leading `word` that ends at a word boundary.
fn strip_word<'a>(rest: &'a str, word: &str) -> Option<&'a str> {
    let after = rest.strip_prefix(word)?;
    (!after.starts_with(|c: char| c.is_alphanumeric() || c == '_')).then_some(after)
}

/// The name of a function declared on this line, after any qualifiers (`pub`, `pub(..)`,
/// `const`, `unsafe`, `async`), and whether the line starts with `pub`.
fn declared_fn(code: &str) -> Option<(&str, bool)> {
    let mut rest = code;
    loop {
        rest = rest.trim_start();
        if let Some(after) = strip_word(rest, "pub") {
            rest = after.trim_start();
            if rest.starts_with('(') {
                rest = rest.split_once(')')?.1;
            }
        } else if let Some(after) = ["const", "unsafe", "async"]
            .iter()
            .find_map(|q| strip_word(rest, q))
        {
            rest = after;
        } else {
            break;
        }
    }
    let name = strip_word(rest, "fn")?.trim_start();
    Some((
        name.split(['(', '<']).next().unwrap_or(""),
        code.starts_with("pub"),
    ))
}

/// The names of every function declared in `code`, for a module written on one line.
fn fns_in(code: &str) -> Vec<&str> {
    code.match_indices("fn ")
        .filter(|&(i, _)| !code[..i].ends_with(|c: char| c.is_alphanumeric() || c == '_'))
        .map(|(i, _)| {
            code[i + 3..]
                .trim_start()
                .split(['(', '<', ' '])
                .next()
                .unwrap_or("")
        })
        .collect()
}

/// Whether `flat` (code with all whitespace removed) has an impl `for` a type named `Epoch`,
/// whatever the path before the name.
fn impl_for_epoch(flat: &str) -> bool {
    flat.match_indices("for").any(|(i, _)| {
        let tail = &flat[i + 3..];
        let end = tail
            .find(|c: char| !(c.is_alphanumeric() || c == '_' || c == ':'))
            .unwrap_or(tail.len());
        let path = &tail[..end];
        path == "Epoch" || path.ends_with("::Epoch")
    })
}

/// Every rule violation in one source file's text. Comments and strings are not code, so a line
/// that starts with `//` is skipped.
fn violations(file: &str, src: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current_fn = String::new();
    let mut in_epoch_mod = false;
    let mut mod_pending = false;
    let mut flat = String::new();
    for (n, line) in src.lines().enumerate() {
        let code = line.trim_start();
        if code.starts_with("//") {
            continue;
        }
        let line_flat: String = code.chars().filter(|c| !c.is_whitespace()).collect();
        flat.push_str(&line_flat);
        let at = format!("{file}:{}", n + 1);
        let opens = line_flat.contains("modepoch{") || (mod_pending && line_flat.starts_with('{'));
        mod_pending = line_flat.ends_with("modepoch");
        if opens && line_flat.matches('{').count() == line_flat.matches('}').count() {
            for name in fns_in(code) {
                if !EPOCH_FNS.contains(&name) {
                    out.push(format!("{at}: a second way to build an `Epoch`: `{name}`"));
                }
            }
        } else if opens {
            in_epoch_mod = true;
        } else if line.starts_with('}') {
            in_epoch_mod = false;
        }
        if let Some((name, is_pub)) = declared_fn(code) {
            current_fn = name.to_string();
            if current_fn.contains("gap") && !GAP_FNS.iter().any(|(f, _)| *f == current_fn) {
                out.push(format!("{at}: a second gap function `{current_fn}`"));
            }
            if current_fn == "gap_index" && is_pub {
                out.push(format!("{at}: `gap_index` is public"));
            }
            if in_epoch_mod && !EPOCH_FNS.contains(&current_fn.as_str()) {
                out.push(format!(
                    "{at}: a second way to build an `Epoch`: `{current_fn}`"
                ));
            }
        }
        let uses_gap_len = code.contains("gap_len") || code.contains("GAP_LEN");
        let subtracts = code.contains("sub(") || code.contains(" - ");
        if uses_gap_len && subtracts && current_fn != "gap_block_number" {
            out.push(format!(
                "{at}: the gap length is subtracted outside `gap_block_number`"
            ));
        }
        let mut rest = code;
        while let Some(i) = rest.find("gap_block_number(") {
            let after = &rest[i + "gap_block_number(".len()..];
            let arg = after.split(',').next().unwrap_or("");
            let is_decl = rest[..i].trim_end().ends_with("fn");
            if !is_decl && arg.contains("round") && !arg.contains("lab_number(") {
                out.push(format!("{at}: `gap_block_number` is fed a round: `{arg}`"));
            }
            rest = after;
        }
        if code.contains("fn committee_for(") && !code.contains("Epoch") {
            out.push(format!("{at}: `committee_for` takes no `Epoch`"));
        }
        if code.contains("head_round")
            && (code.contains("fn send_timeout_gap_in_view(")
                || current_fn == "send_timeout_gap_in_view")
        {
            out.push(format!("{at}: the gap adapter takes a head round"));
        }
    }
    if struct_bodies(&flat, "Epoch")
        .iter()
        .any(|b| b.contains("pub"))
    {
        out.push(format!("{file}: the `Epoch` field is public"));
    }
    if impl_for_epoch(&flat) {
        out.push(format!("{file}: a trait impl that can build an `Epoch`"));
    }
    if struct_bodies(&flat, "HeadView")
        .iter()
        .any(|b| b.contains("round"))
    {
        out.push(format!("{file}: `HeadView` holds a round"));
    }
    out
}

fn lab_sources() -> Vec<(String, String)> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut files = vec![root.join("src/lib.rs")];
    for e in std::fs::read_dir(root.join("tests")).unwrap() {
        let p = e.unwrap().path();
        let name = p.file_name().unwrap().to_string_lossy().to_string();
        if name.ends_with(".rs") && name != "single_gap_path.rs" {
            files.push(p);
        }
    }
    files
        .into_iter()
        .map(|p| {
            (
                p.file_name().unwrap().to_string_lossy().to_string(),
                std::fs::read_to_string(&p).unwrap(),
            )
        })
        .collect()
}

/// The lab source has no violation, and the one subtraction of the gap length is where it
/// should be.
#[test]
fn the_lab_has_one_gap_path() {
    let mut bad = Vec::new();
    let mut subtractions = 0;
    for (name, src) in lab_sources() {
        bad.extend(violations(&name, &src));
        if name == "lib.rs" {
            subtractions = src
                .lines()
                .filter(|l| !l.trim_start().starts_with("//"))
                .filter(|l| l.contains("sub(gap_len)"))
                .count();
        }
    }
    assert!(bad.is_empty(), "{bad:#?}");
    assert_eq!(subtractions, 1, "exactly one `saturating_sub(gap_len)`");
    let lib =
        std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("src/lib.rs")).unwrap();
    assert!(
        lib.contains("fn gap_block_number("),
        "the one gap function exists"
    );
    assert!(
        lib.contains("pub fn committee_for(table: &[(Epoch, Vec<usize>)], epoch: Epoch)"),
        "committee keys are `Epoch`s"
    );
}

/// The scanner itself: each way to break the rule is reported on a small source, with the
/// message of the rule it breaks, so one rule's case cannot pass because of another rule.
#[test]
fn the_scan_reports_each_way_to_break_the_rule() {
    const FIELD: &str = "the `Epoch` field is public";
    const CTOR: &str = "a second way to build an `Epoch`: `new`";
    const TRAIT_IMPL: &str = "a trait impl that can build an `Epoch`";
    let epoch_mod = |open: &str, sig: &str| {
        format!(
            "{open} {{\n    impl Epoch {{\n        {sig} {{\n            Self(n)\n        }}\n    }}\n}}\n"
        )
    };
    let from_u64 = |path: &str| {
        format!(
            "impl From<u64> for {path} {{\n    fn from(n: u64) -> Self {{\n        Self(n)\n    }}\n}}\n"
        )
    };
    let cases: Vec<(&str, String, &str)> = vec![
        (
            "a second gap function",
            "pub fn switch_gap(r: u64) -> u64 {\n    r\n}\n".into(),
            "a second gap function `switch_gap`",
        ),
        (
            "a second subtraction of the gap length",
            "fn helper(n: u64, gap_len: u64) -> u64 {\n    n.saturating_sub(gap_len)\n}\n".into(),
            "the gap length is subtracted outside `gap_block_number`",
        ),
        (
            "a gap read off a round",
            "let g = gap_block_number(round / 900 * 900, e, g);\n".into(),
            "`gap_block_number` is fed a round",
        ),
        (
            "a public gap index",
            "pub fn gap_index(&self, gap: u64) -> u64 {\n    gap\n}\n".into(),
            "`gap_index` is public",
        ),
        (
            "a public epoch field",
            "pub struct Epoch(pub u64);\n".into(),
            FIELD,
        ),
        (
            "a spaced public epoch field",
            "pub struct Epoch( pub u64);\n".into(),
            FIELD,
        ),
        (
            "a crate-public epoch field",
            "pub struct Epoch(pub (crate) u64);\n".into(),
            FIELD,
        ),
        (
            "a named public epoch field",
            "pub struct Epoch {\n    pub n: u64,\n}\n".into(),
            FIELD,
        ),
        (
            "a split public epoch field",
            "#[rustfmt::skip]\npub struct Epoch(\n    pub\n    u64);\n".into(),
            FIELD,
        ),
        (
            "a second epoch constructor",
            epoch_mod("mod epoch", "pub fn new(n: u64) -> Self"),
            CTOR,
        ),
        (
            "a const fn constructor",
            epoch_mod("mod epoch", "pub const fn new(n: u64) -> Self"),
            CTOR,
        ),
        (
            "a pub(crate) const fn constructor",
            epoch_mod("mod epoch", "pub(crate) const fn new(n: u64) -> Self"),
            CTOR,
        ),
        (
            "a pub(super) fn constructor",
            epoch_mod("mod epoch", "pub(super) fn new(n: u64) -> Self"),
            CTOR,
        ),
        (
            "a pub(in path) fn constructor",
            epoch_mod("mod epoch", "pub(in crate::epoch) fn new(n: u64) -> Self"),
            CTOR,
        ),
        (
            "a const unsafe fn constructor",
            epoch_mod("mod epoch", "const unsafe fn new(n: u64) -> Self"),
            CTOR,
        ),
        (
            "an async unsafe fn constructor",
            epoch_mod("mod epoch", "pub async unsafe fn new(n: u64) -> Self"),
            CTOR,
        ),
        (
            "a constructor in a pub mod epoch",
            epoch_mod("pub mod epoch", "pub fn new(n: u64) -> Self"),
            CTOR,
        ),
        (
            "a constructor in a pub(crate) mod epoch",
            epoch_mod("pub(crate) mod epoch", "fn new(n: u64) -> Self"),
            CTOR,
        ),
        (
            "a constructor in a mod epoch with its brace on the next line",
            epoch_mod("mod epoch\n", "pub fn new(n: u64) -> Self"),
            CTOR,
        ),
        (
            "a constructor in a mod epoch on one line",
            "pub mod epoch { impl Epoch { pub fn new(n: u64) -> Self { Self(n) } } }\n".into(),
            CTOR,
        ),
        ("an epoch from a u64", from_u64("Epoch"), TRAIT_IMPL),
        (
            "an epoch from a u64, by crate path",
            from_u64("crate::Epoch"),
            TRAIT_IMPL,
        ),
        (
            "an epoch from a u64, by self path",
            from_u64("self::Epoch"),
            TRAIT_IMPL,
        ),
        (
            "an epoch from a u64, by module path",
            from_u64("epoch::Epoch"),
            TRAIT_IMPL,
        ),
        (
            "a round in the head view",
            "pub struct HeadView {\n    epoch: Epoch,\n    pub round: u64,\n}\n".into(),
            "`HeadView` holds a round",
        ),
        (
            "a bare committee key",
            "pub fn committee_for(table: &[(u64, Vec<usize>)], epoch: u64) -> &[usize] {\n".into(),
            "`committee_for` takes no `Epoch`",
        ),
        (
            "a round-taking adapter",
            "pub fn send_timeout_gap_in_view(head_round: u64, round: u64) {\n".into(),
            "the gap adapter takes a head round",
        ),
    ];
    for (what, src, expected) in &cases {
        let found = violations("x.rs", src);
        assert!(
            found.iter().any(|v| v.contains(expected)),
            "{what}: expected `{expected}`, got {found:?}"
        );
    }
    let clean = "pub fn gap_block_number(number: u64, epoch_len: u64, gap_len: u64) -> u64 {\n    start.saturating_sub(gap_len)\n}\nlet g = gap_block_number(lab_number(round), e, g);\n// pub fn switch_gap(r: u64)\nmod epoch {\n    pub struct Epoch(u64);\n    impl Epoch {\n        pub const fn of_round(round: u64, epoch_len: u64) -> Self {\n            Self(round / epoch_len)\n        }\n    }\n}\nimpl Clone for MyEpoch {}\nimpl From<Epoch> for u64 {}\nmod epoch { impl Epoch { pub fn of_round(r: u64, e: u64) -> Self { Self(r / e) } } }\npub fn later() {}\npub struct HeadView {\n    epoch: Epoch,\n    number: u64,\n}\n";
    assert!(
        violations("x.rs", clean).is_empty(),
        "{:?}",
        violations("x.rs", clean)
    );
}

/// `LabChain::head` names the epoch of the view round, which is the epoch of the head block
/// only when no skip run is as long as an epoch; a run of a whole epoch is refused.
#[test]
fn a_skip_run_shorter_than_an_epoch_is_accepted() {
    for chain in [
        LabChain::FLAT,
        LabChain::NO_LAG,
        LabChain::STEPS_UP,
        LabChain::COVERS_START,
        LabChain {
            offset: 0,
            skips: &[(850, 899)],
        },
    ] {
        let _ = chain.head(1750, 900);
    }
}

#[test]
#[should_panic(expected = "a skip run must be shorter than an epoch")]
fn a_skip_run_of_a_whole_epoch_is_refused() {
    let chain = LabChain {
        offset: 0,
        skips: &[(850, 900)],
    };
    chain.head(1750, 900);
}

#[test]
#[should_panic(expected = "a skip run must be shorter than an epoch")]
fn a_long_skip_run_after_a_short_one_is_refused() {
    let chain = LabChain {
        offset: 0,
        skips: &[(100, 5), (850, 900)],
    };
    chain.head(1750, 900);
}

#[test]
#[should_panic(expected = "a skip run must be shorter than an epoch")]
fn a_long_skip_run_before_a_short_one_is_refused() {
    let chain = LabChain {
        offset: 0,
        skips: &[(100, 900), (1000, 5)],
    };
    chain.head(1750, 900);
}
