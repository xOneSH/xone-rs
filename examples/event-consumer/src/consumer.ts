// A resumable log consumer. It keeps a cursor (the last block whose logs it applied, with its hash) and a ledger of
// the blocks it applied, so it can (1) fill the gap after a disconnect from eth_getLogs, (2) undo a block that a
// reorg replaced, and (3) stop, without moving the cursor, when the node no longer holds the history it needs.
// Quantities are bigint: a JSON-RPC quantity never goes through Number.

export type Log = {
  address: string;
  topics: string[];
  data: string;
  blockNumber: bigint;
  blockHash: string;
  logIndex: bigint;
  removed?: boolean;
};

/// What the consumer needs from a node. `getLogs` takes an inclusive range.
export interface Rpc {
  blockNumber(): Promise<bigint>;
  blockHash(n: bigint): Promise<string | null>;
  getLogs(from: bigint, to: bigint): Promise<Log[]>;
}

/// The effect of a log on the application. `revert` must exactly undo `apply`.
export interface Effect {
  apply(log: Log): void;
  revert(log: Log): void;
}

export type Cursor = { number: bigint; hash: string };

/// Thrown when the node refuses the range because it is older than its history window. The cursor stays put.
export class HistoryWindowError extends Error {
  from: bigint;
  to: bigint;
  constructor(from: bigint, to: bigint, cause: string) {
    super(
      `history for blocks ${from}..${to} is not available (${cause}); ` +
        `restart from a node with archive state or from a newer cursor, and decide what to do with the missed range`,
    );
    this.from = from;
    this.to = to;
  }
}

/// The error text xone returns for a range below the window (`unsupported history`).
export function isHistoryRefusal(e: unknown): boolean {
  return e instanceof Error && /unsupported history|history is not available|pruned/i.test(e.message);
}

export class Consumer {
  /// Applied blocks above the finality depth, newest last: enough to undo a reorg.
  private ledger: { number: bigint; hash: string; logs: Log[] }[] = [];

  private rpc: Rpc;
  private effect: Effect;
  cursor: Cursor;
  private opts: { span?: bigint; keep?: number; confirmations?: bigint };

  constructor(rpc: Rpc, effect: Effect, cursor: Cursor, opts: { span?: bigint; keep?: number; confirmations?: bigint } = {}) {
    this.rpc = rpc;
    this.effect = effect;
    this.cursor = cursor;
    this.opts = opts;
  }

  /// Undo every applied block above `number`.
  private rollbackTo(number: bigint): void {
    while (this.ledger.length > 0 && this.ledger[this.ledger.length - 1].number > number) {
      const b = this.ledger.pop()!;
      for (const l of [...b.logs].reverse()) this.effect.revert(l);
    }
    const top = this.ledger[this.ledger.length - 1];
    if (top) this.cursor = { number: top.number, hash: top.hash };
    else if (this.cursor.number > number) this.cursor = { number, hash: this.cursor.hash };
  }

  /// A `removed: true` notification, or a head that replaced one we applied: drop what we applied from that block on.
  async onRemoved(log: Log): Promise<void> {
    this.rollbackTo(log.blockNumber - 1n);
  }

  /// Reconcile with the node: undo replaced blocks, then apply every block above the cursor in order.
  /// Call it after a reconnect and on every new head. Returns the number of blocks applied.
  async sync(): Promise<number> {
    // 1. the block at the cursor must still be the one we applied
    for (;;) {
      const h = await this.rpc.blockHash(this.cursor.number);
      if (h === this.cursor.hash || this.ledger.length === 0) break;
      this.rollbackTo(this.cursor.number - 1n);
    }
    // 2. catch up in bounded ranges
    const span = this.opts.span ?? 500n;
    const head = (await this.rpc.blockNumber()) - (this.opts.confirmations ?? 0n);
    let applied = 0;
    while (this.cursor.number < head) {
      const from = this.cursor.number + 1n;
      const to = from + span - 1n < head ? from + span - 1n : head;
      let logs: Log[];
      try {
        logs = await this.rpc.getLogs(from, to);
      } catch (e) {
        if (isHistoryRefusal(e)) throw new HistoryWindowError(from, to, (e as Error).message);
        throw e;
      }
      const byBlock = new Map<bigint, Log[]>();
      for (const l of logs) {
        if (l.removed) continue;
        byBlock.set(l.blockNumber, [...(byBlock.get(l.blockNumber) ?? []), l]);
      }
      for (let n = from; n <= to; n++) {
        const hash = await this.rpc.blockHash(n);
        if (hash === null) return applied; // the node moved back under us: the next sync() settles it
        const ls = (byBlock.get(n) ?? []).sort((a, b) => Number(a.logIndex - b.logIndex));
        if (ls.some((l) => l.blockHash !== hash)) return applied; // a reorg inside the range: try again later
        for (const l of ls) this.effect.apply(l);
        // commit: the ledger and the cursor move together, after the block is applied
        this.ledger.push({ number: n, hash, logs: ls });
        this.cursor = { number: n, hash };
        applied++;
      }
      const keep = this.opts.keep ?? 128;
      if (this.ledger.length > keep) this.ledger.splice(0, this.ledger.length - keep);
    }
    return applied;
  }
}
