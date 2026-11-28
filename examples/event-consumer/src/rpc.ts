// A JSON-RPC client over fetch, and a WebSocket loop that reconnects with a bounded back-off. Node 22 or later.
import type { Log, Rpc } from "./consumer.ts";

/// A JSON-RPC quantity ("0x..." with no leading zeros) to bigint. Never Number: balances exceed 2^53.
export function quantity(s: string): bigint {
  if (!/^0x(0|[1-9a-f][0-9a-f]*)$/i.test(s)) throw new Error(`not a quantity: ${s}`);
  return BigInt(s);
}
export const toQuantity = (n: bigint): string => "0x" + n.toString(16);

export class HttpRpc implements Rpc {
  private id = 0;
  private url: string;
  private address?: string;
  constructor(url: string, address?: string) {
    this.url = url;
    this.address = address;
  }

  async call(method: string, params: unknown[]): Promise<any> {
    const r = await fetch(this.url, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: ++this.id, method, params }),
      signal: AbortSignal.timeout(10_000),
    });
    const j = await r.json();
    if (j.error) throw new Error(`${method}: ${j.error.message}`);
    return j.result;
  }
  async blockNumber(): Promise<bigint> {
    return quantity(await this.call("eth_blockNumber", []));
  }
  async blockHash(n: bigint): Promise<string | null> {
    const b = await this.call("eth_getBlockByNumber", [toQuantity(n), false]);
    return b ? b.hash : null;
  }
  async getLogs(from: bigint, to: bigint): Promise<Log[]> {
    const filter: Record<string, string> = { fromBlock: toQuantity(from), toBlock: toQuantity(to) };
    if (this.address) filter.address = this.address;
    const raw: any[] = await this.call("eth_getLogs", [filter]);
    return raw.map((l) => ({
      address: l.address,
      topics: l.topics,
      data: l.data,
      blockNumber: quantity(l.blockNumber),
      blockHash: l.blockHash,
      logIndex: quantity(l.logIndex),
      removed: l.removed,
    }));
  }
  /// Poll for a receipt for at most `timeoutMs`; returns null on timeout (the transaction may still be pending).
  async waitForReceipt(hash: string, timeoutMs = 30_000, everyMs = 500): Promise<any | null> {
    const end = Date.now() + timeoutMs;
    while (Date.now() < end) {
      const r = await this.call("eth_getTransactionReceipt", [hash]);
      if (r) return r;
      await new Promise((ok) => setTimeout(ok, everyMs));
    }
    return null;
  }
}

/// Subscribe to new heads over WebSocket. On every open (first or after a drop) `onOpen` runs first, so the caller
/// can reconcile the gap before it trusts the stream. Reconnects after 1 s, doubling to 30 s; returns a stop function.
export function watchHeads(wsUrl: string, onOpen: () => Promise<void>, onHead: () => Promise<void>): () => void {
  let stopped = false;
  let delay = 1000;
  let sock: WebSocket | undefined;
  const open = () => {
    if (stopped) return;
    sock = new WebSocket(wsUrl);
    sock.onopen = () => {
      delay = 1000;
      sock!.send(JSON.stringify({ jsonrpc: "2.0", id: 1, method: "eth_subscribe", params: ["newHeads"] }));
      onOpen().catch((e) => console.error("reconcile failed:", e.message));
    };
    sock.onmessage = () => {
      onHead().catch((e) => console.error("sync failed:", e.message));
    };
    sock.onclose = () => {
      if (stopped) return;
      setTimeout(open, delay);
      delay = Math.min(delay * 2, 30_000);
    };
    sock.onerror = () => sock?.close();
  };
  open();
  return () => {
    stopped = true;
    sock?.close();
  };
}
