//! One generator for the bounded-collection properties: a run of pushes and removes over
//! a key space the test picks, so keys repeat and a remove can hit a held entry. Each property
//! applies the run to its collection and checks the length and byte bounds after every step.

use proptest::prelude::*;

#[derive(Clone, Copy, Debug)]
pub(crate) enum Op {
    Push(u32),
    Remove(u32),
}

/// Up to `len` operations, three pushes to one remove, keys below `keys`.
pub(crate) fn ops(keys: u32, len: usize) -> impl Strategy<Value = Vec<Op>> {
    prop::collection::vec(
        prop_oneof![
            3 => (0..keys).prop_map(Op::Push),
            1 => (0..keys).prop_map(Op::Remove),
        ],
        0..len,
    )
}
