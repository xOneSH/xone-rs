// Usage: node --experimental-strip-types src/main.ts <http-url> <ws-url> <contract-address> <start-block>
// Counts ERC-20 Transfer volume per recipient (bigint), resumes from <start-block>, survives disconnects and reorgs.
import { Consumer, HistoryWindowError, type Effect, type Log } from "./consumer.ts";
import { HttpRpc, watchHeads } from "./rpc.ts";

const [http, ws, address, start] = process.argv.slice(2);
if (!http || !ws || !address || start === undefined) {
  console.error("usage: main.ts <http-url> <ws-url> <contract-address> <start-block>");
  process.exit(2);
}
const TRANSFER = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef";
const received = new Map<string, bigint>();
const adjust = (l: Log, sign: 1n | -1n) => {
  if (l.topics[0] !== TRANSFER || l.topics.length < 3) return;
  const to = "0x" + l.topics[2].slice(26);
  received.set(to, (received.get(to) ?? 0n) + sign * BigInt(l.data));
};
const effect: Effect = { apply: (l) => adjust(l, 1n), revert: (l) => adjust(l, -1n) };

const rpc = new HttpRpc(http, address);
const startBlock = BigInt(start);
const c = new Consumer(rpc, effect, { number: startBlock - 1n, hash: (await rpc.blockHash(startBlock - 1n)) ?? "" });
const run = async () => {
  try {
    const n = await c.sync();
    if (n > 0) console.log(`applied ${n} block(s), cursor ${c.cursor.number}`, Object.fromEntries(received));
  } catch (e) {
    if (e instanceof HistoryWindowError) {
      console.error(e.message); // the cursor did not move
      process.exit(3);
    }
    throw e;
  }
};
watchHeads(ws, run, run);
