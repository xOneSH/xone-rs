//! The one place outside this crate's own modules that names the EVM engine.
//!
//! `xone-executor` and the sweep tool reach the engine only through these paths (the same module
//! layout as revm, so a call site changes by its prefix alone). revm is the only backend; a second
//! engine would replace the re-exports here. Zero behaviour change.

// Only the modules the remaining callers use; new callers use [`crate::api`] instead.
pub use revm::{
    bytecode, context, context_interface, database, database_interface, handler, inspector,
    interpreter, primitives, state, Database, InspectEvm, MainBuilder, MainContext,
};
