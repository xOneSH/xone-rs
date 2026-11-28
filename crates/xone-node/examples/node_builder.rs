//! #198: assemble a node as a library, with replaceable RPC modules.
//!
//! Run: `cargo run -p xone-node --example node_builder`.
//! This example only shows the builder; it does not open a datadir or start listeners.

use xone_node::{Config, NodeBuilder};

fn main() {
    let cfg = Config {
        datadir: std::env::temp_dir().join("xone-node-builder-example"),
        ..Config::default()
    };
    let builder = NodeBuilder::new(cfg).rpc_modules(["eth", "net", "web3"]);
    println!("rpc modules: {}", builder.modules().join(","));
}
