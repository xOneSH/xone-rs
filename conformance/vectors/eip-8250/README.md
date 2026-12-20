# EIP-8250 (keyed nonces), archived at `7188434f`

Pin: ethereum/EIPs `7188434f` (ethereum/EIPs#12714), the older text of EIP-8141 that this EIP built on.

This directory holds the EIP text at that pin and its transaction hash vectors. The code that ran it is deleted (decision in `docs/decisions/frame-profile-placement.md`): keyed nonces: `nonce_keys` list, `nonce_seq`, the `NONCE_MANAGER` storage, the `nonceKeys` parameter of `eth_getTransactionCount` and the pool keyed-nonce rules. EIP-8250 (keyed nonces) is a Draft outside Hegota devnet-0, and the pinned EIP-8141 text `2a8d5a46` requires `nonce_keys` to be empty and has no assertion mode.

Git history keeps the code (the commit before the deletion). When a scheduled fork or a Hegota devnet scope includes this EIP, start from these files and that history, on the new pin.
