# Gas refund cap is 1/2 of the gas used until `Eip1559Block`, then 1/5

**Rule.** The refund counter is capped at `gasUsed / 2` before `Eip1559Block` and at `gasUsed / 5` from it, although London (EIP-3529) is active earlier. The SSTORE-clear and SELFDESTRUCT refund amounts follow the table, so they also change at `Eip1559Block`.

**Source**
- `core/state_transition.go:1343-1363` `calcRefund`: on XDC the quotient is `RefundQuotientEIP3529` only if `IsEIP1559`.
- `core/vm/eips.go:166` `enable3529`, part of the London set (`core/vm/jump_table.go:208-213`), which XDC replaces by the marker set until `Eip1559Block`.

**Networks.** All.

**Rust.** `XdcRules::max_refund_quotient` is written into revm's `GasParams` by `xone_evm::gas::gas_params`.

**Vectors.** Real Apothem transactions with archive prestate, each caught by its mutant: `conformance/vectors/evm/regression/refund-cap-before-1559-54785247-1.json` (cap 1/2: gas used 127,937; a cap of 1/5 gives 148,430) and `refund-cap-after-1559-78414778-0.json` (cap 1/5: gas used 142,337; a cap of 1/2 gives 118,221). Tests `refund_cap_before_eip1559_at_54_7m` and `refund_cap_after_eip1559_at_78_4m` in `conformance/sweep/tests/regression.rs`.
