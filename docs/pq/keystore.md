# PQ keystore format, backup path and TLS plan (#1960)

Groundwork only. `crates/xone-signer/src/pq_keystore.rs` can encrypt and decrypt a labelled PQ secret, and its tests do. No node command writes or loads one yet, and no PQ id is active (`never_active`). Existing v3 secp256k1 keystores are unchanged and still open (`pq_and_v3_files_are_not_interchangeable`, plus the existing v3 vectors).

## 1. File format `xone-pq-1`

```json
{
  "version": "xone-pq-1",
  "algorithm": 2,
  "algorithm_name": "ML-DSA-65",
  "public_key": "<hex>",
  "crypto": {
    "cipher": "aes-128-ctr", "ciphertext": "<hex>", "cipherparams": {"iv": "<hex 16 B>"},
    "kdf": "scrypt", "kdfparams": {"dklen": 32, "n": 262144, "r": 8, "p": 1, "salt": "<hex 32 B>"},
    "mac": "<hex>"
  },
  "id": "<uuid v4>"
}
```

- **Algorithm named:** `algorithm` is a reserved id from [algorithm-ids.md](algorithm-ids.md) (`0x0002`–`0x0005`), and `algorithm_name` must agree with it. Any other id is refused on write and on read.
- **Not usable as a secp256k1 key by mistake:** `version` is a string, so the v3 reader (`version: 3`) refuses the file. A v3 file has no `algorithm` and is refused by the PQ reader.
- **Label bound into the MAC:** `mac = keccak256(dk[16..32] || ciphertext || "xone-pq-1" || algorithm (u16 BE) || public_key)`. The MAC is checked before decryption. A file relabelled to another id, or carrying another public key, does not open (`a_wrong_password_or_a_relabelled_file_does_not_open`).
- **KDF not weakened:** scrypt with the v3 profiles (`Standard` N = 2^18, r = 8, p = 1; `Light` N = 2^12). The reader refuses N outside 2^12..2^18. AES-128-CTR is kept (IR 8547 Table 6, category 1). A move to AES-256-CTR would be a `xone-pq-2` version, not a silent change.
- **What the secret is:** the scheme's seed where FIPS defines one (ML-DSA ξ, 32 B; ML-KEM d‖z, 64 B), otherwise the full secret key (SLH-DSA). At most 4,896 B.

## 2. Backup path

- A PQ key file is backed up exactly like a v3 keystore: the file plus the password, kept apart. Nothing else is needed, because the public key and the algorithm are in the file.
- **Validators:** the PQ masternode key must be backed up **before** its registration transaction (#1961 section 3). A key lost after registration means the masternode must register a new one in a later epoch. The safety record (ADR-010) is never restored from a backup that is behind it; this holds for the PQ key state too.
- **Rotation:** a new key is a new file and a new registration. Old files are kept until the new registration is final, then destroyed as the operator's v3 policy says.
- `xone account` will gain `--pq <id>` for new, import and export only at activation. Until then, no command reads this format.

## 3. TLS on listeners

- **Today:** every rustls listener and client in the tree (`xone-rpc/src/tls.rs`, `xone-signer/src/remote.rs`, `xone-node/src/observe/wire.rs`) uses `with_safe_default_protocol_versions()`. That is TLS 1.3 and 1.2, and TLS 1.3 is preferred in negotiation. New listeners must use the same builder. TLS 1.2 is not switched off, so authenticated RPC that operators rely on keeps working.
- **Hybrid ML-KEM in TLS (plan, pinned):** rustls offers the `X25519MLKEM768` group through its `aws-lc-rs` provider. The tree uses the `ring` provider, which does not offer it. The switch is one provider change per builder, behind a release decision, with:
  1. the `rustls` and `aws-lc-rs` versions pinned exactly in `Cargo.lock`, and a row in [implementations.md](implementations.md);
  2. `X25519MLKEM768` first in the group list, and `X25519` kept for peers without it, since TLS negotiates the group and there is no downgrade without a handshake failure;
  3. the build and supply-chain review for the C/asm in `aws-lc-sys`.
  
  It is not done in this change.

## 4. Left for activation (#1961)

- Commands to create, import and export a PQ key file, and the signer path that uses it.
- Vectors for the format in a second client (Gate Q-4), and wallet and remote-signer support (Q-6).

## Node-key container (#1956)

A future PQ node identity (for example the ML-KEM-768 key of the hybrid RLPx handshake, #1957) lives in `<datadir>/nodekey.pq`, an `xone-pq-1` file as above, mode 0600. It names its algorithm id, and the id is bound into the MAC. `nodekey::load_pq` reads it and returns nothing when the file is absent. Nothing in the node calls it: the devp2p identity stays the geth-format secp256k1 `nodekey`, and every PQ id is refused by `AlgorithmId::from_id` until activation.
