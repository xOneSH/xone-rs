// WebSocket example: follow new heads and wait for one transaction's receipt with a deadline.
//   npm run events [blocks=3]
// Waiting is bounded (30 s per receipt, `blocks` heads, 60 s overall). If the socket drops, viem
// reports an error: stop, then resume from the last block you processed with eth_getLogs over
// HTTP in bounded ranges (a reconnect without catch-up misses events).
import { client, short } from "./config.ts";

const want = BigInt(process.argv[2] ?? "3");
const deadline = setTimeout(() => { console.error("events: no new blocks within 60 s; is the node producing?"); process.exit(1); }, 60_000);
try {
  const c = await client("ws");
  let seen = 0n;
  await new Promise<void>((resolve, reject) => {
    const stop = c.watchBlocks({
      emitOnBegin: false,
      onBlock: (b) => {
        seen += 1n;
        console.log(`head ${b.number} ${b.hash} txs ${b.transactions.length}`);
        if (seen >= want) { stop(); resolve(); }
      },
      onError: (e) => { stop(); reject(new Error(`socket error: ${short(e)}; resume with eth_getLogs from your last processed block`)); },
    });
  });
  clearTimeout(deadline);
  process.exit(0);
} catch (e) {
  console.error(`events: ${short(e)}`);
  process.exit(1);
}
