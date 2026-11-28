# Slashing-protection interchange

`xone account safety-export` and `xone account safety-import` move XDC signer
safety history between hosts as a versioned JSON document (`xdc-1`), in the
style of EIP-3076. The document holds the genesis hash, the signer address, and
the watermarks for proposals, votes, timeouts, V1 seals, and their signing
roots. It never contains private keys or passwords.

The durable record stays at `<datadir>/xone/safety/safety.rec`. Stop the node
before import or export so the safety file lock is free.

## Export

```text
xone account safety-export --datadir <datadir> <file>
```

The command reads the chain marker (`xone-chain.json`) and the safety record,
and writes `<file>` with mode 0600. A missing record, a locked file, or a
`--address` that does not match the record is a typed refusal. Verify the
document is JSON with `"interchange_format_version": "xdc-1"` and the expected
`genesis_hash`.

## Import

```text
xone account safety-import --datadir <datadir> <file>
```

The command refuses:

- a malformed document or a format version other than `xdc-1`
- a `genesis_hash` that does not match this datadir's chain marker
- an entry whose watermarks are behind the local record (`lower history`)
- duplicate identities in one document, or conflicting signing roots at the
  same round

A successful import never lowers an existing watermark. Equal history is a
no-op. A document that is ahead raises only the higher fields and advances the
record sequence. Pass `--address` when the document lists more than one signer.

Unsupported: there is no live RPC for interchange, and eth2 EIP-3076 documents
(`interchange_format_version: "5"`) are not accepted. This profile is XDC-only.

## Check

After import, export again and confirm the watermarks are at least those of the
source document and the genesis hash is unchanged.
