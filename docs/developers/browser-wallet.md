# Browser wallet and Remix against a local xOneRS dev node (#727)

This guide connects a browser wallet (MetaMask or any EIP-3085 wallet) and Remix to a local
`xone --dev` chain. Everything stays on loopback; only the one Remix origin is allowed.
Commands and the RPC/origin behaviour below were run against `xone --dev` on 14 November 2026
(`main`); the wallet and Remix screens themselves are described, not recorded.

## 1. Start the dev node

```sh
xone --dev --http.corsdomain https://remix.ethereum.org --ws --ws.origins https://remix.ethereum.org
```

It prints the chain (`dev chain 1337`), `http on localhost:8545`, and one funded account of the
public test mnemonic:

```text
0: 0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266 key 0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80
```

**That key is public and for development only.** Import it into a separate test wallet profile,
never one that holds real funds, and never use it on a real network. The dev chain lives in a
temporary datadir; it cannot be restarted, so a new start is a new chain (reset the wallet
account's activity after a restart, or the nonce will be wrong).

HTTP and WS listen on 127.0.0.1 only. Do not set `--http.addr 0.0.0.0`, wildcard origins (`*`)
or the `admin`/`debug` APIs for this guide: none of them are needed.

## 2. Add the chain to the wallet

Network fields (the wallet's "add network manually" form):

| Field | Value |
|---|---|
| Network name | xOne dev (local) |
| RPC URL | `http://127.0.0.1:8545` |
| Chain ID | `1337` (hex `0x539`, the answer of `eth_chainId`) |
| Currency symbol | `XDC` |
| Decimals | 18 |

From a page script (EIP-3085):

```json
{
  "method": "wallet_addEthereumChain",
  "params": [{
    "chainId": "0x539",
    "chainName": "xOne dev (local)",
    "nativeCurrency": { "name": "XDC", "symbol": "XDC", "decimals": 18 },
    "rpcUrls": ["http://127.0.0.1:8545"]
  }]
}
```

Then import the test key above ("import account", private key). The balance shows
1,000,000,000 XDC.

## 3. Remix

1. Open https://remix.ethereum.org (exactly this origin; it is the one the node allows).
2. Deploy & run → Environment → "Injected Provider" (your wallet). Check the wallet is on
   "xOne dev (local)" and the account is the test account.
3. Compile and deploy a sample contract (for example the default `Storage.sol`), confirm in the
   wallet, then call `store(42)` and `retrieve()`.

Without a wallet you can use "Custom - External Http Provider" with `http://127.0.0.1:8545`.

## 0x and xdc addresses

The wallet and Remix show `0x…` addresses. XDC tools often show the same address as `xdc…`: it is
the same 20 bytes with a different prefix, nothing about the account changes. Paste the `0x` form
into the wallet and Remix.

## Origins: what is allowed and what is refused

HTTP (`--http.corsdomain`) and WebSocket (`--ws.origins`) are controlled separately.

| Request | Result |
|---|---|
| HTTP preflight from `https://remix.ethereum.org` | `204` with `access-control-allow-origin: https://remix.ethereum.org` |
| HTTP preflight from any other origin | `204` without `access-control-allow-origin`: the browser blocks the call |
| WS upgrade from `https://remix.ethereum.org` | `101 Switching Protocols` |
| WS upgrade from any other origin | `403 Forbidden`, body `origin not allowed` |
| `admin_nodeInfo` over HTTP | `-32601 the method admin_nodeInfo does not exist/is not available` (not offered) |

## Errors and fixes

| Symptom | Cause | Fix |
|---|---|---|
| Remix: "Failed to fetch" / CORS error in the browser console | the page origin is not in `--http.corsdomain` | restart with the exact origin, scheme included (`https://remix.ethereum.org`) |
| WS client: `403 origin not allowed` | origin not in `--ws.origins` | add that exact origin to `--ws.origins` |
| Wallet: "chain ID returned by the RPC does not match" | wrong chain ID typed | use 1337 |
| Wallet: "nonce too low" or a stuck pending transaction after restarting the node | the dev chain is new, the wallet remembers the old one | wallet settings → clear activity / reset account |
| Wallet cannot connect | node not running, or the RPC URL is not `127.0.0.1:8545` | check the start output line `rpc: http listening on 127.0.0.1:8545` |
