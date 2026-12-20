//! Exact header and body validation, as every accepting node runs it. Pure functions
//! with typed errors; no I/O, no clock, no configuration switch. The rules and their
//! geth-XDC lines are in `spec/consensus/`.

mod body;
mod error;
mod eth_header;
mod header;

pub use body::{tx_recipient, Body, BodyVerifier, Receipt, SizeBudget};
pub use error::{BodyError, HeaderError};
pub use eth_header::{
    calc_difficulty, next_excess_blob_gas, validate_header, validate_ommers, Ancestor,
    EMPTY_OMMERS, OMMER_ANCESTORS,
};
pub use header::{Context, Derive, HeaderVerifier, PqKeys, V1Context, V2Context};
