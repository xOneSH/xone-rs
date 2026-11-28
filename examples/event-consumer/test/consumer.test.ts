import test from "node:test";
import assert from "node:assert/strict";
import { Consumer, HistoryWindowError, type Effect, type Log, type Rpc } from "../src/consumer.ts";
import { quantity } from "../src/rpc.ts";

// A fake chain: block n has a hash and the amounts transferred in it (one log per amount).
class Chain implements Rpc {
  blocks: { hash: string; amounts: bigint[] }[] = [{ hash: "g", amounts: [] }];
  floor = 0n; // getLogs below this is refused, as a node does below its history window
  mine(tag: string, ...amounts: bigint[]) {
    this.blocks.push({ hash: `${tag}${this.blocks.length}`, amounts });
  }
  reorg(from: number, tag: string, ...blocks: bigint[][]) {
    this.blocks.length = from;
    for (const a of blocks) this.mine(tag, ...a);
  }
  async blockNumber() { return BigInt(this.blocks.length - 1); }
  async blockHash(n: bigint) { return this.blocks[Number(n)]?.hash ?? null; }
  async getLogs(from: bigint, to: bigint): Promise<Log[]> {
    if (from < this.floor) throw new Error("unsupported history: block is below the window");
    const out: Log[] = [];
    for (let n = Number(from); n <= Number(to) && n < this.blocks.length; n++)
      this.blocks[n].amounts.forEach((a, i) =>
        out.push({ address: "0xc", topics: [], data: "0x" + a.toString(16), blockNumber: BigInt(n), blockHash: this.blocks[n].hash, logIndex: BigInt(i) }));
    return out;
  }
}

function total() {
  const t = { sum: 0n, seen: [] as string[] };
  const effect: Effect = {
    apply: (l) => { t.sum += BigInt(l.data); t.seen.push(`${l.blockNumber}:${l.logIndex}`); },
    revert: (l) => { t.sum -= BigInt(l.data); t.seen = t.seen.filter((s) => s !== `${l.blockNumber}:${l.logIndex}`); },
  };
  return { t, effect };
}
const big = 10n ** 30n; // far above 2^53: never through Number

test("a disconnect gap is filled once, with no missing and no duplicate event", async () => {
  const c = new Chain(); const { t, effect } = total();
  const k = new Consumer(c, effect, { number: 0n, hash: "g" }, { span: 2n });
  c.mine("a", 1n, 2n); c.mine("a", 4n);
  assert.equal(await k.sync(), 2);
  // the socket drops here; blocks arrive meanwhile
  c.mine("a", big); c.mine("a"); c.mine("a", 8n);
  assert.equal(await k.sync(), 3);
  assert.equal(await k.sync(), 0, "a second sync applies nothing");
  assert.equal(t.sum, 1n + 2n + 4n + big + 8n);
  assert.deepEqual(t.seen, ["1:0", "1:1", "2:0", "3:0", "5:0"]);
  assert.equal(k.cursor.number, 5n);
});

test("a replaced block is reversed and its replacement applied", async () => {
  const c = new Chain(); const { t, effect } = total();
  const k = new Consumer(c, effect, { number: 0n, hash: "g" });
  c.mine("a", 10n); c.mine("a", 20n); c.mine("a", 40n);
  await k.sync();
  assert.equal(t.sum, 70n);
  c.reorg(2, "b", [5n], [7n]); // blocks 2 and 3 replaced
  await k.sync();
  assert.equal(t.sum, 10n + 5n + 7n);
  assert.equal(k.cursor.hash, "b3");
});

test("a removed:true notification undoes the block before the head moves", async () => {
  const c = new Chain(); const { t, effect } = total();
  const k = new Consumer(c, effect, { number: 0n, hash: "g" });
  c.mine("a", 3n); c.mine("a", 9n);
  await k.sync();
  await k.onRemoved({ address: "0xc", topics: [], data: "0x9", blockNumber: 2n, blockHash: "a2", logIndex: 0n, removed: true });
  assert.equal(t.sum, 3n);
  assert.equal(k.cursor.number, 1n);
  await k.sync(); // the chain still has a2: it is applied again once
  assert.equal(t.sum, 12n);
});

test("a history-window refusal stops catch-up and leaves the cursor where it was", async () => {
  const c = new Chain(); const { t, effect } = total();
  c.mine("a", 1n); c.mine("a", 2n); c.mine("a", 3n);
  c.floor = 3n;
  const k = new Consumer(c, effect, { number: 0n, hash: "g" });
  await assert.rejects(k.sync(), (e: Error) => e instanceof HistoryWindowError && e.from === 1n && /archive/.test(e.message));
  assert.equal(k.cursor.number, 0n);
  assert.equal(t.sum, 0n);
});

test("quantities are bigint and a malformed one is refused", () => {
  assert.equal(quantity("0xde0b6b3a7640000"), 10n ** 18n);
  assert.equal(quantity("0x" + (2n ** 80n).toString(16)), 2n ** 80n);
  assert.throws(() => quantity("0x0a"));
  assert.throws(() => quantity("12"));
});
