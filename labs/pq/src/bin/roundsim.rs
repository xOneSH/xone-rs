//! Lab round simulator: `roundsim [--n 4,25,73,108] [--rounds 1800] [--epoch 900] [--k 100] [--seed 0]`.
//! One process, no network. Prints one JSON object per validator count. Lab timings, not a
//! performance claim; byte figures are arithmetic. See `docs/plans/pq/roundsim-run-*.md`.

#[path = "../limits.rs"]
#[allow(dead_code)]
mod limits;
#[path = "../qc.rs"]
#[cfg_attr(test, allow(dead_code))]
mod qc;
#[path = "../roundsim.rs"]
mod roundsim;

const FLAGS: [&str; 5] = ["--n", "--rounds", "--epoch", "--k", "--seed"];

/// Every argument must be a known flag followed by a value; anything else stops the run.
fn parse() -> std::collections::HashMap<String, String> {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let mut m = std::collections::HashMap::new();
    for pair in a.chunks(2) {
        match pair {
            [f, v] if FLAGS.contains(&f.as_str()) => {
                assert!(m.insert(f.clone(), v.clone()).is_none(), "{f} given twice");
            }
            _ => panic!("usage: roundsim [--n 4,25,73,108] [--rounds 1800] [--epoch 900] [--k 100] [--seed 0]"),
        }
    }
    m
}

fn num(m: &std::collections::HashMap<String, String>, name: &str, default: u64) -> u64 {
    m.get(name).map_or(default, |v| {
        v.parse().unwrap_or_else(|_| panic!("{name}: not a number"))
    })
}

fn main() {
    let m = parse();
    let ns: Vec<usize> = m
        .get("--n")
        .map_or("4,25,73,108", String::as_str)
        .split(',')
        .map(|s| s.parse().expect("--n: list of counts"))
        .collect();
    let (rounds, epoch, k, seed) = (
        num(&m, "--rounds", 1800),
        num(&m, "--epoch", 900),
        num(&m, "--k", 100),
        num(&m, "--seed", 0),
    );
    assert!(
        epoch > 0 && rounds > 0,
        "--rounds and --epoch must be positive"
    );
    std::thread::Builder::new()
        .stack_size(64 << 20)
        .spawn(move || {
            for n in ns {
                assert!((1..=254).contains(&n), "--n: 1..=254");
                let c = roundsim::Config {
                    n,
                    rounds,
                    epoch,
                    k,
                    seed,
                };
                println!("{}", roundsim::run(&c).json());
            }
        })
        .unwrap()
        .join()
        .unwrap();
}
