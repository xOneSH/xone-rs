# Keys: operator guide

Crate: `xone-signer`. Specs: `spec/keys/keystore-v3.md`, `spec/keys/node-key.md`. Status: the key readers, the `xone account` commands and the producer's signer exist; the sections below are the current commands. Block production on a public network needs the owner's approval; mainnet (chain 50) is refused.

## From an encrypted account to a validated signer

`ops/xone-signer-setup.sh --keystore FILE --address 0xADDR --password FILE --datadir DIR [--network apothem] [--apply]`
walks the steps below in order and stops at the first that fails; it never prints a key:

1. `xone account verify-backup` decrypts the file in memory and requires exactly `--address`. A wrong address or password stops here and nothing is configured.
2. With `--apply` only, `xone account import-keystore` copies the encrypted file into `DIR/keystore` (without `--apply` nothing is written).
3. `xone account roles` reports the identities read-only.

It then prints the `EXTRA_ARGS=--mine ...` line **commented out**: enabling block production stays a separate, explicit
action that needs the owner's approval on a public network (and `ops/xone-validator-readiness.py` first). Failing fixtures:
`ci/test-xone-signer-setup.sh`.

## Which keys

| Key | File | Format | Used for |
|---|---|---|---|
| Validator (producer) key | a geth keystore v3 file, for example `<datadir>/keystore/UTC--...` | encrypted JSON (scrypt or pbkdf2) | signing votes, timeouts, seals. Only the V2 safety unit may call it. |
| Password | a password file you choose, for example `<datadir>/miner.password` | plain text, first line is the password (a trailing `\r` is dropped) | unlocking the keystore at start |
| Node key | `<datadir>/nodekey` | 64 hex characters | devp2p identity (the enode id) |

Use the keystore that `geth account new` (or the XDC tooling) wrote. xOneRS reads scrypt light, scrypt standard and pbkdf2 files. It does not read version 1 or presale files; convert them with geth first.

## Permissions

- Keystore file, password file and `nodekey`: mode **0600** or narrower (0400 is fine). Owner only.
- The data directory: 0700. xOneRS creates a missing directory with 0700.
- A file with any group or other bit, or any execute bit, is **refused** with a `Permissions` error that names the file and the mode. Fix it with `chmod 600 <file>`.
- xOneRS does not check who owns the file or the mode of the directory above it. Keep the keystore directory 0700 yourself.

## What xOneRS never does

- It never writes a private key, a password or a decrypted key to a log, an error message, a panic message, an RPC response or a metric. Tests sign 1,000 digests at trace level and format every error path, and fail if the key appears raw, in hex, or in base64.
- It never accepts a key or password on the command line or in an environment variable (so it cannot show in `ps` or `/proc`).
- It never silently replaces a node key. If `nodekey` exists but cannot be read or is malformed, the node stops with an error and leaves the file alone. A new `nodekey` is created only when the file is missing. (geth creates a new one after any read error; the node identity then changes without notice.)
- `--nodekey <file>` (same format and 0600 check) or `--nodekeyhex <64 hex digits>` sets the node key instead; the datadir `nodekey` is then neither read nor created, and the two flags cannot be combined. Prefer the file: a hex on the command line is visible in `ps`. `dumpconfig` hides the hex.
- It never writes a validator key. It only reads a keystore you made.
- It never leaves key or password bytes in memory after use on purpose: they are zeroized when dropped. An OS that swaps the process or writes a core dump is outside what the program can prevent; disable swap and core dumps on a validator host.
- It never signs through the remote-signer interface with a fencing token older than one the signer has already seen: the request is refused (`StaleFence`).

## Errors you may see

| Error | Meaning | Action |
|---|---|---|
| `WrongPassword` | the MAC did not match | check the password file (first line only, no extra spaces); the keystore file may also be damaged |
| `Malformed` | not keystore JSON, wrong version, bad hex, key not 32 bytes, address field differs from the key, or a KDF cost above the cap | re-export the key with geth; do not edit the file |
| `UnsupportedKdf` / `UnsupportedCipher` | the file uses something other than scrypt, pbkdf2/hmac-sha256, aes-128-ctr | re-encrypt with geth |
| `Permissions` | mode wider than 0600 | `chmod 600 <file>` |
| `Io` | open or read failed (the kind is shown, not the content) | check the path and the owner |

## Remote signer

`--signer.remote` and `--signer.address` send signing requests to an HTTP service instead of a local keystore. The envelope, retry policy, and operator flags are in [remote-signer.md](remote-signer.md). A PKCS#11 HSM is reached through the reference service in [remote-signer.md](remote-signer.md#run-the-reference-custody-service); cloud KMS is still a later item. A seat move between hosts is still the manual sequence: stop the old signer, confirm it is gone, then start the new one (ADR-010 section 8).

> **Warning:** xone-custody is a reference/test implementation, not supported for production keys. Authentication is the only control: it accepts callers on a 0600 Unix socket by default, with a bearer token on loopback TCP, or with a client certificate under mutual TLS, and anyone who can reach that socket or holds that token or certificate can get any digest signed, including any transaction (the domain is not part of what is signed). It keeps no anti-equivocation record and has not had an external review.

## Keystore accounts: `xone account`

geth's `account` commands (`cmd/geth/accountcmd.go`), backed by `xone_signer::keystore_dir`:

```sh
xone account new    --datadir D --password pw.txt [--lightkdf]
xone account import key.hex --datadir D --password pw.txt [--lightkdf]
xone account list   --datadir D
xone account update 0xADDR --datadir D --password old.txt --new-password new.txt [--lightkdf]
```

* Files go in `<datadir>/keystore`, or in `--keydir DIR`. The directory is created with mode 0700, and each file is written with mode 0600 under geth's name `UTC--<time>--<address>`.
* The format is keystore v3 with scrypt and AES-128-CTR. The cost is geth `StandardScryptN`/`P` (N=262144, r=8, p=1); with `--lightkdf` it is `LightScryptN`/`P` (N=4096, p=6). geth reads these files, and xone reads geth's (`tests/keystore_dir.rs`, `tests/vectors.rs`).
* Passwords come from files only. A password file holds its first line and must have mode 0600. There is no interactive prompt.
* `import` reads a hex private key file (geth `crypto.LoadECDSA`: 64 hex characters, then only whitespace) with mode 0600. It refuses an address the directory already holds.
* `update` decrypts with the old password and writes the same key under the new one through a temporary file renamed over the original, so the path stays the same.
* Output shows addresses and paths only, never a key or a password.
* The node's `--keystore` flag still names one keystore **file** for block production. Pass it one of these files.

## Which key is which: `xone account roles`

`xone account roles --datadir D [--etherbase ADDR] [--password FILE]` reports, without unlocking
anything: the p2p node identity (`<datadir>/nodekey` and its node id, the peer id in enode URLs,
not an account), the validator address given by `--etherbase` and its keystore file, the keystore
accounts, and whether the password file exists with mode 600. A configured file that is missing
(no keystore file for the validator address, no password file, an open password-file mode) is
named and the command exits 1. No key or password bytes are printed; keystore files are not
decrypted.

## Encrypted keystore backups

`xone account export --datadir D --out /backup/keys-2026-11 [--address A]...` copies the selected
keystore files, still encrypted, into a new directory (mode 700, files 600) with `MANIFEST.json`
(address, file name and keccak256 digest of each file, restore steps). It refuses a file that is
not an encrypted V3 keystore, writes nothing until every file has passed, and only reads the
keystore. Passwords and the signer safety record are never included. `xone account
verify-export DIR` reports each file as ok, CHANGED or MISSING (exit 1 when any is not ok).

## Validator readiness report

`ops/xone-validator-readiness.py --network apothem --rpc http://127.0.0.1:8545 --datadir D
--etherbase 0xADDR [--password FILE] [--json]` reports chain identity (genesis hash), sync, key
configuration (`xone account roles`, no secret printed), masternode membership and `eth_mining`,
each `ok`, `fail` or `unavailable`. The verdict is FOLLOWER without `--etherbase`, NOT QUALIFIED
on mainnet, NOT READY when a check is not ok, and READY TO REQUEST otherwise (exit 0 only then).
It never unlocks a key, sends a transaction or starts mining; enabling signing stays a separate
explicit action.


## Delete a key after a verified backup

`xone account delete --datadir D --address 0xADDR --backup /backup/keys` checks that the node is
stopped (the datadir and signer safety locks are free), that `--backup` is a verified
`account export` of this address, and that the current keystore file still matches the manifest
digest. It then prints the file it would remove and leaves the signer safety record alone.
Nothing is deleted until you pass `--apply`. A running node, a missing or changed backup, or an
inexact address is refused and the keystore is left unchanged.

## Check a key backup

`xone account verify-backup FILE --password pw.txt [--address 0xADDR]` decrypts the keystore
file in memory and prints its address. It fails on a wrong password, when the file's `address`
field disagrees with the key, or when `--address` is a different key. It writes no keystore file,
safety record or transaction, so it is safe on any host; the backup copy may have any mode, the
password file must be mode 0600.

## Import an existing keystore file

`xone account import-keystore FILE --datadir D --password pw.txt` copies an encrypted V3 keystore
file into `D/keystore` byte for byte after it unlocks with the password and its address field
matches the key; no raw private key is needed. The copy gets mode 0600 and is written through a
hidden temporary file and a rename. A wrong password, a malformed file or an address already in
the keystore leaves the keystore unchanged.

## Typing a password instead of a file

Without `--password`, `xone account new|import|update|import-keystore|verify-backup` asks at the
terminal with echo off; a new password (`new`, `import`, the new one of `update`) is asked twice
and two different entries write nothing. Ctrl-C or Ctrl-D cancels and writes nothing; the terminal
mode is restored. When the input is not a terminal (a script, a pipe) the command refuses and
asks for `--password FILE` (mode 0600). Typed passwords stay in buffers cleared after use.

## Runtime key manager

The `admin_*ValidatorKey` methods are served only where the admin namespace is enabled
(authenticated IPC or a loopback-authenticated listener). They list, import, disable, enable,
and rotate validator keys and return only public metadata (address, file name, enabled,
hasSafety). Import and rotate pause block production and leave the new key disabled.
`admin_enableValidatorKey(address)` enables a key only when a signer safety record of that key
exists (the base record is this key's, or the `safety.rec` in `<datadir>/xone/safety/identities/<addr>/` is); another
key's record does not count, and `hasSafety` is reported per key. For a key that never signed
anywhere, `admin_enableValidatorKey(address, true)` enables it without one and the node logs a
warning; its record is made at its first round. Secret material is never returned.

## Slashing-protection interchange

To move signing history to another host without copying `safety.rec`, use
`xone account safety-export` and `safety-import`. The workflow, refusals, and
unsupported cases are in [slashing-protection.md](slashing-protection.md).

## Runtime validator identity switch

A follower or standby node can attach or switch a validator signing key at runtime over local IPC
without restarting:

```sh
xone signer set-identity /path/to/keystore.json --password /path/to/pw.txt [--datadir D | --ipcpath P] [--json]
xone signer set-identity https://signer.example.com:8443 [--address 0xADDR] [--datadir D | --ipcpath P] [--json]
xone signer clear-identity [--datadir D | --ipcpath P] [--json]
```

* `xone_setSigner` and `xone_clearSigner` are exposed over local IPC only; HTTP and WebSocket calls are refused.
* Runtime identity changes are refused on mainnet (chain 50) unless `--dev` is active.
* Before switching to a new key, the producer enforces the ADR-010 quiet window against recent BFT votes, timeouts, and headers observed for that address, and opens its `safety.rec` state before signing.
* Every swap that took effect (`from`, `to`, `timestamp`, `reason`) is appended to `<datadir>/xone/safety/signer-swaps.log` with `sync_all`.
* A key swapped in while the base record holds another key keeps its record under `<datadir>/xone/safety/identities/<addr>/`; a restart with that key uses it. A key the log names whose record is gone is refused (`safety record missing`), as boot refuses a lost base record.
* A `signer-swaps.log` written before this rule also names swap attempts that failed: it was written before the swap. A key named only by such an attempt has no record, so its first swap is refused with `safety record missing`. If you know that key never signed on this node, stop the node, copy the log to `signer-swaps.log.pre-upgrade`, rewrite it without only the lines whose `"to"` is that key (`grep -vi '"to":"0xADDR"' signer-swaps.log.pre-upgrade > signer-swaps.log`), start the node and swap again. Do not move the whole log aside: the other keys it names would lose the missing-record check.
* The base record and an `identities/<addr>` record that hold the same key (left by an older version after the base record was removed) are refused at boot and on a swap: either can be the newer one. Keep the one with the higher rounds and move the other away. Compare them offline, with the node stopped: `xone account safety-export base.json` reads the base record; then move the base `safety.rec` aside, copy the `safety.rec` of `identities/<addr>` in its place, run `xone account safety-export id.json`, and put the base record back. Do not start a producer to read the rounds: it could sign from the older record.
* A swap that fails after the old key was taken down puts the old key back with its quiet-window state; the error says so. A swap keeps a `miner_stop` pause: call `miner_start` to resume.

## PQ role keys: backup and restore drill (devnet)

A PQ devnet validator has three ML-DSA-65 role keys (seal, vote, timeout) as `<prefix>-seal.json`, `<prefix>-vote.json` and `<prefix>-timeout.json` (`xone pq keygen`, mode 0600, one password). Run this drill once per validator before it registers its keys, and again after any change to the key files or the signer host.

1. **Back up.** Copy the three files and the password file to offline media. Record `xone pq keygen`'s `key-keccak256` line for each role.
2. **Check the copy.** On another host, run `xone pq convert --in <copy> --out /tmp/check.json --password <pw>` for each copy. It checks the MAC and the ML-DSA-65 key pair without signing. Delete `/tmp/check.json` after the check.
3. **Restore drill.** Stop the signer (`xone pq signer`) or the node (`--mine.pq-key`). Move the live key files aside. Restore the three copies, mode 0600. Start again and confirm the log line names the vote, timeout and seal keys, and that `xone pq status --address <validator>` shows the vote key as registered.
4. **Safety record.** Do not restore the node's safety record from a backup. The record in `<datadir>/xone/safety` is never lowered. For the remote signer, keep its `--state-dir`: a lost fence file is refused at start unless `--init-fence`, and that flag is for the first start only.
5. **A key that is lost.** There is no recovery path for a lost role key on the devnet registry yet (`docs/pq/role-key-recovery.md`). A stolen key that still signs is revoked with `xone pq revoke --role <role>`. A lost key keeps the role from signing until the validator leaves with the 0x88 `resign`.
