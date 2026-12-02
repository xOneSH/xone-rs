# Checkpoint provider comparison (`xone snapshot checkpoint`)

Issue: checkpoint provider comparison. Compare an allowlist of HTTPS snapshot providers and accept only a pinned or quorum-matching checkpoint before a fallback import.

```
xone snapshot checkpoint \
  --fallback-providers https://snap1.example/xone \
  --fallback-providers https://snap2.example/xone \
  [--checkpoint 0x…] \
  [--quorum 2] \
  [--token-file token] \
  [--discover]
```

`xone snapshot import` takes the same flags. When `--in` is omitted, or that source is unavailable, the command selects a provider from the allowlist and downloads its `/snapshot` using the signed manifest's SHA-256.

## Rules

- Providers must use `https://`. Plaintext `http://` is allowed only on a loopback host.
- A checkpoint is accepted only when it matches `--checkpoint`, or when at least `--quorum` providers (default: a majority of the allowlist) advertise the same signed anchor and state root.
- `--discover` is off by default. Extra provider URLs advertised by the allowlist are ignored unless it is set, and those URLs still have to be HTTPS (or loopback HTTP).
- A health response (`200` without a signed XSS1 manifest) cannot select a checkpoint, even if every provider is up.
- When `--token-file` is set, each manifest's HMAC-SHA256 is checked with that token. An unsigned body is not a checkpoint. The file must be mode 0600.

The command prints the selected provider, anchor, state root and snapshot URL as JSON. It does not import the snapshot by itself.
