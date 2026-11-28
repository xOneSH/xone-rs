// Network selection and checks (#705). Every value that is a chain quantity stays a bigint.
import { createPublicClient, defineChain, http, webSocket, type Chain, type PublicClient } from "viem";

export type NetName = "local" | "apothem";

const NETS: Record<NetName, { id: number; http?: string; ws?: string }> = {
  // `xone --dev`: chain 1337, loopback endpoints (docs/developers/browser-wallet.md)
  local: { id: 1337, http: "http://127.0.0.1:8545", ws: "ws://127.0.0.1:8546" },
  // Apothem: no default endpoint on purpose; public use needs an explicit XONE_RPC.
  apothem: { id: 51 },
};

export function network(): { name: NetName; chain: Chain; httpUrl: string; wsUrl?: string } {
  const name = (process.env.XONE_NETWORK ?? "local") as NetName;
  const n = NETS[name];
  if (!n) throw new Error(`XONE_NETWORK must be local or apothem, not ${name}`);
  const httpUrl = process.env.XONE_RPC ?? n.http;
  if (!httpUrl) throw new Error(`${name}: set XONE_RPC to the endpoint you chose (no public default)`);
  const wsUrl = process.env.XONE_WS ?? n.ws;
  const chain = defineChain({
    id: n.id,
    name: `xone-${name}`,
    nativeCurrency: { name: "XDC", symbol: "XDC", decimals: 18 },
    rpcUrls: { default: { http: [httpUrl], webSocket: wsUrl ? [wsUrl] : [] } },
  });
  return { name, chain, httpUrl, wsUrl };
}

/** A client after checking that the endpoint serves the expected chain. */
export async function client(transport: "http" | "ws" = "http"): Promise<PublicClient> {
  const net = network();
  if (transport === "ws" && !net.wsUrl) throw new Error("set XONE_WS for the WebSocket examples");
  const c = createPublicClient({
    chain: net.chain,
    transport: transport === "ws" ? webSocket(net.wsUrl, { timeout: 10_000 }) : http(net.httpUrl, { timeout: 10_000, retryCount: 1 }),
  }) as PublicClient;
  let id: number;
  try {
    id = await c.getChainId();
  } catch (e) {
    throw new Error(`cannot reach ${transport === "ws" ? net.wsUrl : net.httpUrl}: ${short(e)}. Is the node running (xone --dev)?`);
  }
  if (id !== net.chain.id) throw new Error(`endpoint serves chain ${id}, expected ${net.chain.id} (${net.name}); refusing to continue`);
  return c;
}

/** One actionable line for an RPC error. */
export function short(e: unknown): string {
  const err = e as { shortMessage?: string; details?: string; message?: string };
  return [err.shortMessage, err.details].filter(Boolean).join(": ") || String(err.message ?? e);
}

/** wei (bigint) as an exact decimal XDC string; never through Number. */
export function xdc(wei: bigint): string {
  const neg = wei < 0n, w = neg ? -wei : wei;
  const frac = (w % 10n ** 18n).toString().padStart(18, "0").replace(/0+$/, "");
  return `${neg ? "-" : ""}${w / 10n ** 18n}${frac ? "." + frac : ""}`;
}
