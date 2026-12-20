# PQ keystore format, backup path and TLS plan

Active on QNet (chain 5051, devnet) from block 2700, for ML-DSA-65 masternode keystores of this format: a masternode reads them (`--mine.pq-key`) to sign hybrid votes, timeouts and seals from `pqConsensusBlock` 2700. Not active on any other network. Not active on any network, including QNet: the other PQ ids, the TLS plan and the custody and remote-signer proposal below. `crates/xone-signer/src/pq_keystore.rs` can encrypt and decrypt a labelled PQ secret, and its tests do. Existing v3 secp256k1 keystores are unchanged and still open (`pq_and_v3_files_are_not_interchangeable`, plus the existing v3 vectors).

## 1. File format `xone-pq-2`

```json
{
  "version": "xone-pq-2",
  "algorithm": 2,
  "algorithm_name": "ML-DSA-65",
  "public_key": "<hex>",
  "crypto": {
    "cipher": "aes-256-ctr", "ciphertext": "<hex>", "cipherparams": {"iv": "<hex 16 B>"},
    "kdf": "scrypt", "kdfparams": {"dklen": 64, "n": 262144, "r": 8, "p": 1, "salt": "<hex 32 B>"},
    "mac": "<hex>"
  },
  "id": "<uuid v4>"
}
```

- **Algorithm named:** `algorithm` is a reserved, storable id from [algorithm-ids.md](algorithm-ids.md) (`0x0002`–`0x0004`, `0x0008` and `0x000b`–`0x0015`; `pq_keystore::STORABLE`), and `algorithm_name` must agree with it. Any other id is refused on write and on read. An id of a stateful scheme (`0x0006`, `leanXMSS-Keccak256-2L16`) is not storable here; an implementation that cannot enforce one use per leaf must not hold such a key. Builds with `pq-profiles-lab` also store the 144-bit and 160-bit leanXMSS profiles (`0x0007` and `0x0016`). The leaf log enforces their one-use-per-leaf rule. A file that still names id `0x0004` as `SLH-DSA-SHA2-128s` is refused.
- **Not usable as a secp256k1 key by mistake:** `version` is a string, so the v3 reader (`version: 3`) refuses the file. A v3 file has no `algorithm` and is refused by the PQ reader.
- **Label bound into the MAC:** `mac = keccak256(dk[32..64] || iv || ciphertext || "xone-pq-2" || algorithm (u16 BE) || public_key)`. The MAC is checked before decryption. The iv is covered too: a file with any one field changed (iv, salt, ciphertext, mac, public key, n, r, p or the id) does not open (`prop_any_changed_field_is_refused`). A file relabelled to another id, or carrying another public key, does not open (`a_wrong_password_or_a_relabelled_file_does_not_open`). Files written before the iv joined the MAC (7 Dec 2026) fail with `WrongPassword`: make them again.
- **KDF and cipher:** scrypt with the v3 profiles (`Standard` N = 2^18, r = 8, p = 1; `Light` N = 2^12), asking for a 64-byte key: the first 32 bytes are the AES-256-CTR key and the last 32 bytes are the 256-bit Keccak-256 MAC key. The reader refuses N outside 2^12..2^18 and any `dklen` other than 64. A 256-bit cipher key is not below the category 3 and 5 secrets it wraps (ML-DSA-65 and ML-DSA-87). There is no AEAD: the format is encrypt-then-MAC with a Keccak-256 MAC, as in v3. scrypt is not an SP 800-132 password-based KDF (that standard approves PBKDF2); this is a recorded deviation, kept for parity with v3 files and tooling.
- **What the secret is, one form per id, exact lengths:** the ML-DSA seed (ξ, 32 B, FIPS 204 Algorithm 6) or the full secret key for SLH-DSA (SK.seed ‖ SK.prf ‖ PK.seed ‖ PK.root, 4n = 64, 96 or 128 B for the 128, 192 and 256 sets, FIPS 205 Table 2). Each id has one form and one length. `pq_keystore::sizes(id)` gives (secret, public key): `0x0002` (32, 1,952), `0x0003` (32, 2,592), `0x0004` (64, 32), `0x0008` (32, 1,312), `0x000b`, `0x0010`, `0x0011` (64, 32), `0x000c`, `0x000d`, `0x0012`, `0x0013` (96, 48), `0x000e`, `0x000f`, `0x0014`, `0x0015` (128, 64). The keystore keeps only the secret length; the public key length is `xone_primitives::pq_sizes`, and a test over every u16 checks that the keystore ids, names and sizes agree with the id registry. `encrypt` does not derive the public key, so a tool that writes a file reads it back with `decrypt_checked` (`pqkey generate` does, and deletes a file that does not open). `encrypt` and `decrypt_checked` refuse any other length as `Malformed("PQ secret or public key length")`, before scrypt runs on a file.
- **Key pair checked on open:** `decrypt_checked(json, password, &dyn PairCheck)` derives the public key from the stored secret after the MAC and compares it with the file's; a mismatch is `Malformed("key pair mismatch")`. The shipping tree has no PQ crate, so the caller supplies the derivation (the lab's is `Lab` in `labs/pq/src/bin/pqkey.rs`, using `fips204` and `fips205`, for every storable id; for SLH-DSA it recomputes the root from the three seeds and also compares the key's embedded PK.seed ‖ PK.root with it; `labs/pq/tests/pq_keystore_pair.rs` covers ids 2, 3 and 4 only); the activation build supplies the reviewed library's. `decrypt_checked` is the only public reader; the unchecked reader is private. The node has no caller for this keystore reader.

- **Per id, what is written** (`the_writer_makes_xone_pq_2` loops over every storable id):

  | id | algorithm | NIST category | cipher | MAC key bits | version written |
  |---|---|---|---|---|---|
  | `0x0002` | ML-DSA-65 | 3 | AES-256-CTR | 256 | `xone-pq-2` |
  | `0x0003` | ML-DSA-87 | 5 | AES-256-CTR | 256 | `xone-pq-2` |
  | `0x0004` | SLH-DSA-SHA2-128s | 1 | AES-256-CTR | 256 | `xone-pq-2` |

  Basis: SP 800-133r2 section 5.3 (a key that protects another key must give at least the strength of the protected key) and section 6.2.3 (key wrapping and encryption of keys). NIST IR 8547 Table 6 lists the transition of the classical algorithms that these ids stand in for; it is context, not a wrapping rule. The 256-bit cipher key is above the category 3 and 5 secrets and so also covers category 1. There is one format for all ids, so a writer cannot pick a weaker one for a larger secret.

- **`xone-pq-1` is read again (10 Dec 2026):** GP5 `geth account pq-keygen` writes `xone-pq-1` (`aes-128-ctr`, `dklen` 32, MAC `keccak256(dk[16..32] || ciphertext || "xone-pq-1" || algorithm || public_key)`, no iv), and every QNet 5051 validator key it made is in that format. The reader opens it, MAC first, and only through `decrypt_checked`, whose pair check also covers the iv the pq-1 MAC does not bind. The writer still makes only `xone-pq-2`. `xone pq convert --in <pq-1 file> --out <pq-2 file> --password <file>` rewrites a file as pq-2 under the same password (`a_xone_pq_1_file_opens_and_converts_to_pq_2`, and `a_gp5_xone_pq_1_file_opens_and_converts_to_pq_2` on a file made by GP5 geth).

## 2. Backup path

- To recover a stateless PQ key, back up the file and password separately. Keep any validator safety records as required by the signer.
- For a stateful lab key, back up the key and its leaf log. Recovering the key from the keystore only reconstructs the key material and its leaf range. Follow the [leaf-log restore procedure](../ops/pq-leaf-log.md#restore) before resuming signing.
- **Validators:** the PQ masternode key must be backed up **before** its registration transaction (the PQ fork activation plan section 3). A key lost after registration means the masternode must register a new one in a later epoch. The safety record (ADR-010) is never restored from a backup that is behind it; this holds for the PQ key state too.
- **Rotation:** a new key is a new file and a new registration. Old files are kept until the new registration is final, then destroyed as the operator's v3 policy says.
- `xone account` will gain `--pq <id>` for new, import and export only at activation. Until then, no command reads this format.

### 2.1 Stateful lab keys and EIP-8310

[EIP-8310](https://github.com/ethereum/EIPs/blob/104f9902ce7432f59e54f17ef9559c89367de800/EIPS/eip-8310.md)
is a draft. This comparison records the current xOneRS lab behavior. The shared
container and signing-state interchange for xOneRS and XDPoSChain remain open.

| Area | EIP-8310 draft | xOneRS lab behavior |
|---|---|---|
| Container | Version 5 extends ERC-2335 with explicit scheme parameters and a non-authoritative state snapshot. | `xone-pq-2` uses scrypt and AES-256-CTR with a Keccak-256 MAC. Its lab leanXMSS rows (`0x0007` and `0x0016`) store a 32-byte seed and two big-endian `u32` range bounds. See [the keystore reader](../../crates/xone-signer/src/pq_keystore.rs). |
| Signing state | Synchronized keys use EIP-3076 slashing protection. Counter-mode keys use a dedicated atomic store. | The local leaf log records reservations and stored signatures. The keystore supplies key material and its allowed range. The chain floor supplied at restore adds a lower bound on permitted rounds. |
| Durability | The state advance must be durable before the signature is released. | The signer syncs a leaf reservation before signing. A reservation without a stored signature is burned on recovery. A completed retry returns the stored signature. |
| Concurrent ranges | Optional disjoint ranges have exclusive assignment and a durable state store per range. | The log enforces the key's range and locks its local file. Cross-host fencing and exclusive assignment of one key's ranges remain open. |
| Backup and interchange | A signing export includes or references the authoritative state. Signing without current state is refused. | A lab-only command checks a backup and writes a new log with a floor. The operator supplies that floor from a synced node. A valid old log copied into place by hand can still open. Import and export of state with the key as one unit remain open. |

The [process-abort test](../../crates/xone-pq-profile/tests/leaflog_abort.rs) covers a
crash after reservation and a restart after the signature is stored. The
[restore tests](../../crates/xone-pq-profile/src/leaflog/tests.rs) check that a
missing floor is refused and that a restored floor blocks signing through the
next round. The [leaf-log runbook](../ops/pq-leaf-log.md) describes the restore
procedure and its limits. These tests cover local recovery. The two-host clone
and key-plus-state import and export cases still need evidence.

## 3. TLS on listeners

- **Provider and one policy:** every rustls listener and client in the tree is built from `xone_tls::Policy` (crate `xone-tls`, re-exported as `xone_rpc::tls::Policy`): `provider()` is `rustls::crypto::aws_lc_rs::default_provider()` (narrowed under `PqOnly`) and `versions()` is TLS 1.3 and 1.2 (TLS 1.3 alone under `Tls13` and `PqOnly`). The default `Policy::Compatible` keeps TLS 1.2 and the classical groups, so authenticated RPC that operators rely on keeps working. New listeners and clients must use the same builder.
- **Key exchange groups:** the `rustls` feature `prefer-post-quantum` puts `X25519MLKEM768` first. `X25519`, `secp256r1` and `secp384r1` stay offered, so a classical-only peer still connects. TLS negotiates the group, so a peer without the hybrid group gets `X25519`. The handshake test `the_listener_negotiates_x25519mlkem768_and_still_serves_a_classical_only_peer` (`crates/xone-rpc/src/tls.rs`) checks both cases.
- **Strict modes (opt-in per endpoint):** `Tls13` serves TLS 1.3 only; `PqOnly` serves TLS 1.3 with `X25519MLKEM768` only and refuses every other peer at the handshake; `Mlkem1024` serves TLS 1.3 with `MLKEM1024` alone (not hybrid) and refuses a peer that does not offer it. The default stays `Policy::Compatible` (TLS 1.3 and 1.2, all four groups), so a peer without the hybrid group still connects and gets `X25519` or P-256 unless a strict mode is set.

  | Endpoint | Role | Strict flags | Negotiated group logged |
  |---|---|---|---|
  | HTTP and WebSocket RPC (`xone-rpc/src/tls.rs`) | server | `--rpc.tls.policy` | yes |
  | Custody listener (`xone-signer/src/custody.rs`, binary `xone-custody`) | server | `--tls-policy` | yes |
  | Remote-signer client (`xone-signer/src/remote.rs`) | client | `--signer.tls.policy` | yes |
  | JSON-RPC client (`xone-rpc-client`) | client | `Client::with_tls_policy` (library; no flag) | yes |
  | ethstats, OTLP, push and other `observe::wire` clients | client | none, `Compatible` | yes |
  | KMS clients of the custody backends (`custody/kms_common.rs`) | client | none, `Compatible` | yes |

  Each endpoint logs the negotiated version and group at debug (`tls: negotiated`, field `endpoint`), and once per process per endpoint kind at warn (`tls: a session used a classical key exchange`) the first time a session does not use `X25519MLKEM768`. Neither line carries key material or peer data. Tests: `the_custody_listener_applies_its_tls_policy`, `the_remote_signer_client_applies_its_tls_policy` (`xone-signer`), `the_tls_policy_decides_whether_a_classical_only_server_is_reached` (`xone-rpc-client`), `strict_modes_refuse_what_they_name_and_the_default_still_serves_tls12` (`xone-rpc`). Operator page: [`docs/ops/rpc-tls.md`](../ops/rpc-tls.md).
- **Not a CNSA 2.0 profile:** `PqOnly` keeps `X25519MLKEM768` (ML-KEM-768, FIPS 203 category 3, with X25519). CNSA 2.0 asks for ML-KEM-1024 (category 5). rustls 0.23.46 has no `SecP384r1MLKEM1024` group (RFC 10024) and lists `MLKEM1024` alone only in its full group set, not in its defaults. `Policy::Mlkem1024` (`--signer.tls.policy mlkem1024`, `--tls-policy mlkem1024`) is an opt-in `MLKEM1024`-only group, not a CNSA 2.0 profile; when rustls offers the hybrid group, it becomes another `Policy` variant. It has no classical share, so it is a recorded deviation from ECCG ACM v3.0 section 5.4 note 62 and BSI TR-02102-1 (2026-01), and it logs one warn per endpoint when the endpoint is built at start-up; see [rpc-tls.md](../ops/rpc-tls.md#deviation-record-mlkem1024-alone). Tests: `the_custody_mlkem1024_listener_negotiates_it_and_refuses_the_rest`, `the_remote_signer_client_with_mlkem1024_refuses_a_signer_without_it`, and `only_pq_only_narrows_the_groups_and_versions` (pins the default list).
- **Certificates:** the key type is the operator's. P-384, P-256 (PKCS#8 and SEC1), RSA and Ed25519 keys load; `p384_p256_and_rsa_certificates_all_serve_the_hybrid_group` checks the first three on TLS 1.3 and 1.2. The node generates no certificates; the test helper's default is P-384. **ML-DSA certificates (RFC 9881): accepted by the library, lab-tested, not supported.** The `rustls` 0.23.46 aws-lc-rs provider lists ML-DSA-44, -65 and -87 as certificate algorithms and TLS 1.3 signature schemes, and `Policy::provider()` edits only the key exchange groups, so nothing in `xone-tls` narrows them. The lab test `tls_mldsa_certs` (`labs/pq/tests/`, feature `tls-mldsa`; fixtures and commands in `labs/pq/testdata/tls-mldsa/`) ran the custody listener with an ML-DSA server certificate and an ML-DSA client CA, and the remote-signer client with an ML-DSA client certificate, for ML-DSA-65 and ML-DSA-87, under `Compatible` and `PqOnly`: all four combinations completed mutual TLS 1.3 with `X25519MLKEM768`, answered `/upcheck` and a signing request, and a client certificate from a second ML-DSA CA was refused each time. See the result table below. "Not supported" means: no operator runbook, no ML-DSA CA run by this project, no test of the RPC listeners or of any other client, and no commitment to keep the library default.

  Result (lab, not a performance claim; sizes are DER bytes of the committed fixtures, one leaf signed by one CA with no intermediate; the server sends its leaf only):

  | Parameter set | Negotiated TLS 1.3 scheme (derived from the key; rustls does not expose it) | Server leaf | Client leaf | CA certificate |
  |---|---|---|---|---|
  | ML-DSA-65 | `mldsa65` 0x0905 | 5604 | 5574 | 5521 |
  | ML-DSA-87 | `mldsa87` 0x0906 | 7562 | 7532 | 7480 |

  Policy results (same for both sets): `Compatible` and `PqOnly` both negotiated TLS 1.3 and `X25519MLKEM768`; the foreign-CA client was refused under both. The test pins the three sizes per set.

## Certificate authentication: decision draft (pending owner decision)

Status: draft. The owner's delegated position of 7 Dec 2026 is recorded here; final approval is pending. This section makes no security or performance claim and changes no shipping code.

**Position (delegated, 7 Dec 2026).** Certificates stay classical. The library default that accepts ML-DSA certificates is kept and documented as "accepted by the library, lab-tested, not supported". Pure ML-DSA-65 or ML-DSA-87 is the path to test. Composite is re-examined once it is an RFC for TLS and a released `rustls` offers it. The project runs no CA.

**Deferral reason (quoted from NIST IR 8547, final, 2026-10-27, read 2026-12-06; not verified by us beyond the text we read).**
- Section 3.1.2 (paraphrased): authentication systems may keep using quantum-vulnerable algorithms until quantum computers able to break them become available; at that point, authentication with those algorithms must move immediately to post-quantum algorithms.
- Section 3.1.3 (TLS): "The cryptographic algorithm used for authentication may be transitioned at a different time, and for that, the considerations in Sec. 3.1.2 apply."
- Section 4.1.1, Table 2: ECDSA, EdDSA and RSA at the listed strengths are "Deprecated after 2030" and "Disallowed after 2035".
- These dates apply to systems that follow NIST. XDC is not bound by them; they are context only. URL: https://csrc.nist.gov/pubs/ir/8547/final

**Option A: pure ML-DSA.** RFC 9881 (October 2025, Standards Track) gives the OIDs, the pure mode with an empty context, the public key and private key formats, and the `keyUsage` rule (section 5). TLS 1.3 signature schemes `mldsa44`, `mldsa65` and `mldsa87` (0x0904 to 0x0906) are in draft-ietf-tls-mldsa-06 (2026-09-11, in the RFC Editor queue, not an RFC). Tested in the lab (above). Cost: chains of 5.5 to 7.6 KB per leaf as measured. Pure ML-DSA has no classical component, so a flaw in ML-DSA alone would break the authentication. URLs: https://www.rfc-editor.org/rfc/rfc9881.html and https://datatracker.ietf.org/doc/draft-ietf-tls-mldsa/

**Option B: composite ML-DSA.** RFC 10073 (November 2026, Standards Track) defines composite ML-DSA in X.509. The TLS part, draft-ietf-tls-composite-mldsa-00, is in working group last call. ANSSI-FT-115 v1.0 (2026-02-02) section 4: "L'ANSSI recommande d'utiliser l'hybridation pour les échanges de clés et l'authentification par signature."; the same section says no official standard for hybrid certificate authentication in TLS 1.3 existed then, and that its recommendations are not normative. Not tested: the pinned `rustls` offers no composite scheme. URLs: https://www.rfc-editor.org/rfc/rfc10073.html , https://datatracker.ietf.org/doc/draft-ietf-tls-composite-mldsa/ , https://messervices.cyber.gouv.fr/documents-guides/transition_post_quantique_tls_1_3.pdf

**Not chosen here.** The owner picks between A and B for the future switch, decides whether to keep the library default or to limit `xone-tls` to classical certificate algorithms (a shipping change, a separate change), and decides who runs an ML-DSA CA.

**Switch-over checklist.** Statuses as of the pinned lock (`rustls` 0.23.46, `rustls-webpki` 0.103.16, `aws-lc-rs` 1.19.0). Re-check when any of the three changes in `Cargo.lock`.

| Item | Status |
|---|---|
| Library support for pure ML-DSA-65 and -87 certificates (custody listener, remote-signer client) | Done in the lab: `tls_mldsa_certs` passes for both sets under `Compatible` and `PqOnly` |
| Library support for composite ML-DSA | Not available: no composite scheme in the pinned `rustls`; waits on the TLS draft becoming an RFC and a `rustls` release |
| RPC HTTP and WebSocket listeners and the other TLS clients with ML-DSA certificates | Not tested; same builder, so expected to behave alike (source reading, not tested) |
| Operator runbook for an ML-DSA CA | Open: only the lab commands in `labs/pq/testdata/tls-mldsa/README.md` exist; they are not a runbook |
| Who runs the ML-DSA CA | Open, owner decision; the project runs no CA |
| Chain size against the endpoint deadlines (custody: 5 s for the request including the handshake; remote signer: 2 s default) | Sizes recorded above (5.5 to 7.6 KB per leaf); handshake time not measured (no timing was taken); a devnet check on a real network needs a host |
| Owner decision: pure or composite | Open, owner decision |
| Owner decision: keep the library default or limit certificate algorithms in `xone-tls` | Open, owner decision; the limit is a shipping change |
| Standards: TLS ML-DSA published as an RFC | Outside: draft-ietf-tls-mldsa-06 is in the RFC Editor queue |
| Client compatibility (OpenSSL 3.5+ clients, Go, browsers, wallets) | Not tested; a client without ML-DSA support is refused at the handshake |

- **What this is not:** a key-exchange group offer on the transport. It does not change any signature, certificate or consensus rule, and it makes no claim of quantum resistance.
- **Pins:** `rustls` 0.23.46, `tokio-rustls` 0.26.6, `aws-lc-rs` 1.19.0, `aws-lc-sys` 0.47.0, exact in `Cargo.lock`. `aws-lc-sys` also brings the build-time crates `cmake`, `dunce` and `fs_extra`. The `ring` crate is no longer in the dependency graph (`cargo tree -i ring` is empty). `Cargo.lock` still lists it as an optional dependency entry of `rustls-webpki`; it is not built.
- **Build need:** `aws-lc-sys` compiles C and assembly. A release build needs a C compiler (`cc`/`gcc` or `clang`) on the build host; `cmake` is only the fallback builder. On Windows MSVC, set `AWS_LC_SYS_PREBUILT_NASM=1` (`ci/release-windows.sh` does) or install NASM. For musl and aarch64 targets the cross C compiler for that target must be on the path. Supply-chain review of the C/asm in `aws-lc-sys` is part of the release decision; `cargo deny` and `cargo audit` pass on the lock (see the pull request).

## PQ remote signer envelope: proposal

**Status: proposal. Not in shipping builds, no activation, no fork row.** `xone-signer` and `xone-custody` accept algorithm `1` only and refuse every other value; that wire is unchanged. The proposal is implemented only as a lab client and a software ML-DSA-65 custody stub in `labs/pq` (`src/pq_signer.rs`, `tests/pq_remote_signer.rs`). No PQ id is active.

It extends the v1 envelope of [`remote-signer.md`](../ops/remote-signer.md) for the reserved ML-DSA-65 id (`0x0002`). The signer receives the full framed preimage `M'` of the [digest decision](hybrid.md), because that decision signs the preimage with pure ML-DSA and an empty FIPS 204 context; a 32-byte digest on the wire would contradict it.

Request, `POST /v1/sign`:

```json
{
  "version": 1,
  "algorithm": 2,
  "domain": "xone/vote-v2",
  "message": "0x…",
  "fence": 1710000000000
}
```

- `algorithm` is the registry id: `2` is ML-DSA-65. `digest` is not sent; `message` is `M'` in hex: `"xone-hybrid-v1" || classical id u16 || pq id u16 || len(tag) u8 || tag || msg` (`hybrid_message`).
- The signer checks that `M'` begins with that label, the pair (`1`, `2`) and the tag of `domain`, and refuses otherwise. It signs only vote and timeout domains. It has no `ctx` field: a `ctx` that is not empty is refused, and an empty one is the same request as none.
- `fence` has the v1 meaning: a lower token than the highest seen gets HTTP 409 `stale_fence`.

Response, HTTP 200: `version`, `algorithm`, `domain` and `message` echoed unchanged, plus `signature` (the 3,309-byte ML-DSA-65 signature, hex). The client refuses a reply whose echo differs from what it sent, and a signature that does not verify over `M'` with an empty context under the key from `/v1/publicKeys`.

`GET /v1/publicKeys` lists entries `{ "algorithm": 2, "publicKey": "0x…" }` (1,952-byte key). A signer that serves a PQ key lists it beside its algorithm 1 entry (the client takes the one algorithm 2 entry); a build without this extension refuses an entry whose algorithm is not `1`, as before.

Limits (sizes by arithmetic, pinned by the lab test): the largest `M'` of a vote (every integer at `u64::MAX`) is 94 bytes and of a timeout 53 bytes, far under the 4 KB `RAW` message limit that AWS states for `ML_DSA_65` (vendor statement, not verified by us; recorded in an internal HSM survey) and the 16 KiB request cap of the reference custody service. The stub refuses a `message` over 4,096 bytes and a request over 16 KiB. External mu is not part of the proposal; it could be added later as an extra mode if a backend needs it.

The signing-safety record stays in the node, as in ADR-010: the node persists the highest voted round before it asks for a signature, and the service keeps only the fence. The lab stub keeps the fence in memory and records the order (fence recorded, then key used), which the test pins; it does not write a file, so durability across a restart is not tested here (the shipping custody service does write and fsync its fence file for algorithm 1). ML-DSA is stateless, so signing two messages for one round is a safety fault of the validator, not a key compromise.

Not established: no hardware (AWS KMS, a PKCS#11 3.2 module, Secure Enclave) signed anything, and no devnet accepted a vote signed this way. Both need a named host.

## 4. Left for activation

- Commands to create, import and export a PQ key file, and the signer path that uses it.
- Vectors for the format in a second client (Gate Q-4), and wallet and remote-signer support (Q-6).

## Node identity and key establishment

The node uses the geth-format secp256k1 `nodekey` for its devp2p identity. A future PQ identity would use a signature key (`0x0002` to `0x0004`), as described in [the transport identity proposal](proposals/transport-identity.md). That identity needs a separate decision.

The ML-KEM-768 key in the [hybrid RLPx design](hybrid-kem.md) is ephemeral. Each handshake attempt creates a fresh key, uses it once for key establishment and destroys it promptly. This follows NIST SP 800-227 section 4.2, rule RS6.

The keystore refuses id `0x0005` on write and on read, including files created by earlier lab tools.

Chain messages are signed with an empty context, unlike off-chain messages: see [key-tooling.md](key-tooling.md#31-chain-messages-context-rule).
