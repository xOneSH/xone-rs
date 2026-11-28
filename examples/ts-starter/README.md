# xOneRS TypeScript starter (viem) (#705)

Minimal, pinned (`viem` 2.57.19, `package-lock.json`) examples for a local `xone --dev` node and
Apothem. Node 22.18+ runs the `.ts` files directly (type stripping); there is no build step.

```sh
xone --dev --ws          # another terminal: chain 1337, http 127.0.0.1:8545, ws 127.0.0.1:8546
npm ci
npm run read             # head and an exact balance
npm run write            # signed transfer with the PUBLIC dev key, bounded receipt wait (30 s)
npm run events -- 3      # follow 3 new heads over WebSocket (60 s deadline)
npm test                 # unit checks (bigint formatting, no public default endpoint)
```

* **Network checks.** `XONE_NETWORK=local|apothem` (default local). Every script first compares
  `eth_chainId` with the expected chain (1337 or 51) and stops on a mismatch.
* **Quantities are bigint.** Balances, values and gas stay `bigint`; `xdc()` formats wei exactly
  without `Number` (XDC balances exceed 2^53 wei).
* **Public submission is explicit.** Apothem has no default endpoint: set `XONE_RPC` (and
  `XONE_WS` for events). `write` on Apothem also needs `XONE_KEY_FILE`, a file holding your test
  key; the local dev key is used only for `local`. Never put a real key in this project.
* **Errors** are one actionable line (`cannot reach ... Is the node running?`, `endpoint serves
  chain 1337, expected 51`), exit 1.
* **Reconnects.** `events` stops on a socket error instead of silently resuming. Resume from the
  last processed block with `eth_getLogs` over HTTP in bounded ranges, so nothing is missed.

Verified on 14 November 2026 against `xone --dev` from `main`: read, write (receipt status
success, 1 XDC arrived), events (2 heads), wrong-chain refusal and node-down error.
