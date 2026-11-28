// Read example: head, balance (exact bigint), chain checks.  npm run read [address]
import { client, short, xdc } from "./config.ts";

const addr = (process.argv[2] ?? "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266") as `0x${string}`;
try {
  const c = await client();
  const [head, bal] = await Promise.all([c.getBlockNumber(), c.getBalance({ address: addr })]);
  console.log(`chain ${c.chain!.id} head ${head}`);
  console.log(`balance of ${addr}: ${bal} wei = ${xdc(bal)} XDC`);
} catch (e) {
  console.error(`read: ${short(e)}`);
  process.exit(1);
}
