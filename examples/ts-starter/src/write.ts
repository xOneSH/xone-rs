// Signed write example: send a value transfer and wait (bounded) for its receipt.  npm run write [to] [wei]
// local: uses the PUBLIC dev test key of `xone --dev` (development only).
// apothem: refuses unless XONE_RPC and XONE_KEY_FILE (a file holding a 0x private key) are set explicitly.
import { readFileSync } from "node:fs";
import { createWalletClient, http, type Hex } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { client, network, short, xdc } from "./config.ts";

const DEV_KEY = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"; // public test key

function signerKey(): Hex {
  const net = network();
  if (net.name === "local") return DEV_KEY;
  if (!process.env.XONE_RPC || !process.env.XONE_KEY_FILE)
    throw new Error(`${net.name}: public submission needs XONE_RPC and XONE_KEY_FILE set explicitly`);
  return readFileSync(process.env.XONE_KEY_FILE, "utf8").trim() as Hex;
}

try {
  const pub = await client();
  const net = network();
  const account = privateKeyToAccount(signerKey());
  const to = (process.argv[2] ?? "0x70997970C51812dc3A010C7d01b50e0d17dc79C8") as `0x${string}`;
  const value = BigInt(process.argv[3] ?? "1000000000000000000"); // wei, parsed as bigint
  const wallet = createWalletClient({ account, chain: net.chain, transport: http(net.httpUrl) });
  const hash = await wallet.sendTransaction({ to, value });
  console.log(`sent ${xdc(value)} XDC from ${account.address} to ${to}: ${hash}`);
  const r = await pub.waitForTransactionReceipt({ hash, timeout: 30_000, pollingInterval: 500 });
  console.log(`receipt: block ${r.blockNumber} status ${r.status} gas ${r.gasUsed}`);
  if (r.status !== "success") process.exit(1);
} catch (e) {
  console.error(`write: ${short(e)}`);
  process.exit(1);
}
