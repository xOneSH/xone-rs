//! Test doubles: [`MemStore`], an in-memory store that follows the ADR-005 protocol step by step
//! and can crash or fail at every kill point, and [`VectorExecutor`], which replays recorded
//! executions. The tests use them; the node and the `xone` binary do not
//! (`import --verify-only` and `export --input` run on a temporary datadir).

mod exec;
mod mem;

pub use exec::VectorExecutor;
pub use mem::{Cut, Disk, Fault, MemStore};
