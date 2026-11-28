import { test } from "node:test";
import assert from "node:assert/strict";
import { xdc } from "../src/config.ts";

test("xdc() is exact for quantities above 2^53", () => {
  assert.equal(xdc(1_000_000_000_000_000_000_000_000_001n), "1000000000.000000000000000001");
  assert.equal(xdc(0n), "0");
  assert.equal(xdc(-1500000000000000000n), "-1.5");
});

test("apothem has no default endpoint", async () => {
  process.env.XONE_NETWORK = "apothem";
  delete process.env.XONE_RPC;
  const { network } = await import("../src/config.ts");
  assert.throws(() => network(), /set XONE_RPC/);
});
