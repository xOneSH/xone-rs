#![allow(clippy::unwrap_used, clippy::expect_used)] // lab test: a panic is the failure report
//! A PQ contract account in plain EVM, no fork (lab, in memory). Roadmap test of the 7 Dec 2026
//! delegated decision on the rotation and recovery flows of `docs/pq/pq-tx-type.md` sections 2, 3 and
//! 3.1 and `docs/pq/proposals/dormant-backup.md`.
//!
//! The account is hand-assembled bytecode (`account_code`), run under XDC mainnet rules
//! (`xone_chainspec::mainnet()`, block 99,000,000) over an in-memory database. ECDSA goes through the
//! live ECRECOVER precompile (0x01). ML-DSA-65 goes through the devnet-only lab precompile 0x0113:
//! the harness swaps in a `PrecompileRow` with `pq_devnet` set (`xone-evm` dev-dependency feature
//! `pq-devnet`), so no chain spec row changes and no mainnet row has the precompile.
//!
//! Account storage: slot 0 owner (ECDSA address), slot 1 mode (0 classical, 1 hybrid, 2 pq-only),
//! slot 2 nonce, slots 0x11 and 0x12 the dormant commitment of family 1 (module-lattice) and 2
//! (hash-based), slots 0x21 and 0x22 their `contested_at`, slots 0x100.. the 1,952 B key in 61 words.
//!
//! Calldata (`P` = PQ signature 3,309 B, `E` = ECDSA `r||s||v` 65 B, `pk` 1,952 B). Every operation
//! signs `M = chain_id || account || nonce || calldata_prefix` (each word 32 B): the PQ parts sign
//! `M` with an empty context, the ECDSA part signs `keccak256(M)` (the separability rule of
//! `docs/pq/hybrid.md`). The nonce is the account's own, so a replay changes `M`.
//!
//! | op | calldata | account mode | rule |
//! | --- | --- | --- | --- |
//! | 1 register | `1 pk P(pk) E` | 0 | both verify; stores pk, mode 1 |
//! | 2 spend | `2 to value P(key) [E]` | 1 (with E), 2 (without) | sends value |
//! | 3 rotate | `3 pk P(old) P(new) [E]` | 1 (with E), 2 (without) | stores the new key |
//! | 4 dormant | `4 family C E` | 0 or 1 | first write stored, a different one sets `contested_at` |
//! | 5 reveal | `5 family alg_id pk P(pk)` | 0 | `keccak256(alg_id \|\| pk)` = stored C; mode 2 |
//!
//! Nothing here proves the scheme secure, the gas final or the design adopted. No PQ id is active.

use std::collections::HashMap;

use alloy_primitives::{keccak256, Address, Bytes, B256, U256};
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen as _, SerDes as _, Signer as _};
use k256::ecdsa::SigningKey;
use revm::{
    context::TxEnv,
    context_interface::JournalTr,
    database::{CacheDB, EmptyDB},
    handler::Handler,
    primitives::TxKind,
    state::{AccountInfo, Bytecode},
    DatabaseCommit,
};
use xone_evm::{
    handler::{build_evm, XdcHandler},
    precompiles::{row, PrecompileRow, XdcPrecompiles},
    spec::{rules_at, XdcBlock},
};

const CHAIN_ID: u64 = 50;
const BLOCK: u64 = 99_000_000;
const ACCT: Address = Address::with_last_byte(0xc1);
const RELAYER: Address = Address::with_last_byte(0xa1);
const TO: Address = Address::with_last_byte(0xb2);
const PK: usize = 1952;
const SIG: usize = 3309;
const EC: usize = 65;
const KEY_SLOT: u64 = 0x100;

// ------------------------------------------------------------------ assembler

const PUSH0: u8 = 0x5f;
const ADD: u8 = 0x01;
const MUL: u8 = 0x02;
const SUB: u8 = 0x03;
const LT: u8 = 0x10;
const EQ: u8 = 0x14;
const ISZERO: u8 = 0x15;
const AND: u8 = 0x16;
const SHL: u8 = 0x1b;
const SHR: u8 = 0x1c;
const KECCAK: u8 = 0x20;
const ADDRESS: u8 = 0x30;
const CALLDATALOAD: u8 = 0x35;
const CALLDATASIZE: u8 = 0x36;
const CALLDATACOPY: u8 = 0x37;
const NUMBER: u8 = 0x43;
const CHAINID: u8 = 0x46;
const POP: u8 = 0x50;
const MLOAD: u8 = 0x51;
const MSTORE: u8 = 0x52;
const SLOAD: u8 = 0x54;
const SSTORE: u8 = 0x55;
const JUMP: u8 = 0x56;
const JUMPI: u8 = 0x57;
const GAS: u8 = 0x5a;
const JUMPDEST: u8 = 0x5b;
const DUP1: u8 = 0x80;
const SWAP1: u8 = 0x90;
const CALL: u8 = 0xf1;
const STATICCALL: u8 = 0xfa;
const REVERT: u8 = 0xfd;
const STOP: u8 = 0x00;

#[derive(Default)]
struct Asm {
    code: Vec<u8>,
    labels: HashMap<String, usize>,
    fixups: Vec<(usize, String)>,
    uniq: usize,
}

impl Asm {
    fn op(&mut self, o: &[u8]) -> &mut Self {
        self.code.extend_from_slice(o);
        self
    }
    /// PUSH of `v` with no leading zero byte (`PUSH0` for zero).
    fn n(&mut self, v: u64) -> &mut Self {
        let b = v.to_be_bytes();
        let z = b.iter().take_while(|x| **x == 0).count();
        if z == 8 {
            return self.op(&[PUSH0]);
        }
        self.code.push(0x5f + (8 - z) as u8);
        self.code.extend_from_slice(&b[z..]);
        self
    }
    fn jumpi(&mut self, l: &str) -> &mut Self {
        self.code.push(0x61);
        self.fixups.push((self.code.len(), l.to_owned()));
        self.code.extend_from_slice(&[0, 0]);
        self.op(&[JUMPI])
    }
    fn jump(&mut self, l: &str) -> &mut Self {
        self.code.push(0x61);
        self.fixups.push((self.code.len(), l.to_owned()));
        self.code.extend_from_slice(&[0, 0]);
        self.op(&[JUMP])
    }
    fn label(&mut self, l: &str) -> &mut Self {
        self.labels.insert(l.to_owned(), self.code.len());
        self.op(&[JUMPDEST])
    }
    fn fresh(&mut self, p: &str) -> String {
        self.uniq += 1;
        format!("{p}{}", self.uniq)
    }
    fn done(mut self) -> Vec<u8> {
        for (at, l) in &self.fixups {
            let to = u16::try_from(self.labels[l]).unwrap();
            self.code[*at..*at + 2].copy_from_slice(&to.to_be_bytes());
        }
        self.code
    }

    // ---- program pieces; memory: 0 pk, 1952 sig, M_AT the message M, OUT, ECIN, ECOUT scratch

    /// Revert unless `calldatasize == base (+ 65 when the account is hybrid)`.
    fn size_check(&mut self, base: u64, hybrid_tail: bool) {
        if hybrid_tail {
            self.n(1)
                .n(1)
                .op(&[SLOAD, EQ])
                .n(EC as u64)
                .op(&[MUL])
                .n(base)
                .op(&[ADD]);
        } else {
            self.n(base);
        }
        self.op(&[CALLDATASIZE, EQ, ISZERO]).jumpi("fail");
    }
    /// Revert unless mode is 0.
    fn mode_is_zero(&mut self) {
        self.n(1).op(&[SLOAD]).jumpi("fail");
    }
    /// Revert unless mode is 1 or 2.
    fn mode_is_registered(&mut self) {
        self.n(1).op(&[SLOAD, ISZERO]).jumpi("fail");
    }
    /// Revert unless mode is 0 or 1.
    fn mode_below_two(&mut self) {
        self.n(2).n(1).op(&[SLOAD, LT, ISZERO]).jumpi("fail");
    }
    /// `M = chain_id || account || nonce || calldata[0..plen]` at `M_AT`.
    fn build_m(&mut self, plen: u64) {
        self.op(&[CHAINID]).n(M_AT).op(&[MSTORE]);
        self.op(&[ADDRESS]).n(M_AT + 32).op(&[MSTORE]);
        self.n(2).op(&[SLOAD]).n(M_AT + 64).op(&[MSTORE]);
        self.n(plen).n(0).n(M_AT + 96).op(&[CALLDATACOPY]);
    }
    /// Copy the 61 stored words of the key to memory 0.
    fn load_key(&mut self) {
        let (top, done) = (self.fresh("lk"), self.fresh("lkd"));
        self.n(0).label(&top);
        self.op(&[DUP1]).n(61).op(&[EQ]).jumpi(&done);
        self.op(&[DUP1]).n(KEY_SLOT).op(&[ADD, SLOAD]);
        self.op(&[DUP1 + 1]).n(5).op(&[SHL, MSTORE]); // DUP2
        self.n(1).op(&[ADD]).jump(&top);
        self.label(&done).op(&[POP]);
    }
    /// Store the 61 words `calldata[off..off + 1952]` as the key.
    fn store_key(&mut self, off: u64) {
        let (top, done) = (self.fresh("sk"), self.fresh("skd"));
        self.n(0).label(&top);
        self.op(&[DUP1]).n(61).op(&[EQ]).jumpi(&done);
        self.op(&[DUP1])
            .n(5)
            .op(&[SHL])
            .n(off)
            .op(&[ADD, CALLDATALOAD]);
        self.op(&[DUP1 + 1]).n(KEY_SLOT).op(&[ADD, SSTORE]);
        self.n(1).op(&[ADD]).jump(&top);
        self.label(&done).op(&[POP]);
    }
    fn copy_pk(&mut self, off: u64) {
        self.n(PK as u64).n(off).n(0).op(&[CALLDATACOPY]);
    }
    fn copy_sig(&mut self, off: u64) {
        self.n(SIG as u64).n(off).n(PK as u64).op(&[CALLDATACOPY]);
    }
    /// STATICCALL 0x0113 over `pk || sig || M`; revert unless the answer is 1.
    fn pq_verify(&mut self, mlen: u64) {
        self.n(32)
            .n(OUT)
            .n(M_AT + mlen)
            .n(0)
            .n(0x0113)
            .op(&[GAS, STATICCALL]);
        self.n(OUT)
            .op(&[MLOAD])
            .n(1)
            .op(&[EQ, AND, ISZERO])
            .jumpi("fail");
    }
    /// ECRECOVER over `keccak256(M)` with `r||s||v` at `calldata[ecoff..]`; revert unless the owner.
    fn ecdsa_check(&mut self, mlen: u64, ecoff: u64) {
        self.n(mlen).n(M_AT).op(&[KECCAK]).n(ECIN).op(&[MSTORE]);
        self.n(ecoff + 64)
            .op(&[CALLDATALOAD])
            .n(248)
            .op(&[SHR])
            .n(ECIN + 32)
            .op(&[MSTORE]);
        self.n(ecoff).op(&[CALLDATALOAD]).n(ECIN + 64).op(&[MSTORE]);
        self.n(ecoff + 32)
            .op(&[CALLDATALOAD])
            .n(ECIN + 96)
            .op(&[MSTORE]);
        self.n(0).n(ECOUT).op(&[MSTORE]);
        self.n(32)
            .n(ECOUT)
            .n(128)
            .n(ECIN)
            .n(1)
            .op(&[GAS, STATICCALL]);
        self.n(ECOUT)
            .op(&[MLOAD])
            .n(0)
            .op(&[SLOAD, EQ, AND, ISZERO])
            .jumpi("fail");
    }
    fn ecdsa_if_hybrid(&mut self, mlen: u64, ecoff: u64) {
        let skip = self.fresh("sh");
        self.n(1).n(1).op(&[SLOAD, EQ, ISZERO]).jumpi(&skip);
        self.ecdsa_check(mlen, ecoff);
        self.label(&skip);
    }
    fn nonce_inc(&mut self) {
        self.n(2).op(&[SLOAD]).n(1).op(&[ADD]).n(2).op(&[SSTORE]);
    }
    /// Revert unless the family byte is 1 or 2. `at` is its calldata offset.
    fn family_ok(&mut self, at: u64) {
        self.n(2)
            .n(1)
            .n(at)
            .op(&[CALLDATALOAD])
            .n(248)
            .op(&[SHR, SUB, LT, ISZERO])
            .jumpi("fail");
    }
}

const M_AT: u64 = 5261; // after pk (1,952) and sig (3,309)
const OUT: u64 = 8192;
const ECIN: u64 = 8300;
const ECOUT: u64 = 8448;

fn account_code() -> Vec<u8> {
    let mut a = Asm::default();
    a.n(0).op(&[CALLDATALOAD]).n(248).op(&[SHR]);
    for (k, l) in [
        (1, "reg"),
        (2, "spend"),
        (3, "rot"),
        (4, "dorm"),
        (5, "rev"),
    ] {
        a.op(&[DUP1]).n(k).op(&[EQ]).jumpi(l);
    }
    a.label("fail").n(0).n(0).op(&[REVERT]);

    // 1 register: op pk P(pk) E
    let plen = 1 + PK as u64;
    a.label("reg").op(&[POP]);
    a.mode_is_zero();
    a.size_check(plen + (SIG + EC) as u64, false);
    a.build_m(plen);
    a.copy_pk(1);
    a.copy_sig(plen);
    a.pq_verify(96 + plen);
    a.ecdsa_check(96 + plen, plen + SIG as u64);
    a.store_key(1);
    a.n(1).n(1).op(&[SSTORE]);
    a.nonce_inc();
    a.op(&[STOP]);

    // 2 spend: op to value P(key) [E]
    a.label("spend").op(&[POP]);
    a.mode_is_registered();
    a.size_check(65 + SIG as u64, true);
    a.build_m(65);
    a.load_key();
    a.copy_sig(65);
    a.pq_verify(96 + 65);
    a.ecdsa_if_hybrid(96 + 65, 65 + SIG as u64);
    a.nonce_inc();
    a.n(0)
        .n(0)
        .n(0)
        .n(0)
        .n(33)
        .op(&[CALLDATALOAD])
        .n(1)
        .op(&[CALLDATALOAD, GAS, CALL, ISZERO])
        .jumpi("fail");
    a.op(&[STOP]);

    // 3 rotate: op pk P(old) P(new) [E]
    a.label("rot").op(&[POP]);
    a.mode_is_registered();
    a.size_check(plen + 2 * SIG as u64, true);
    a.build_m(plen);
    a.load_key();
    a.copy_sig(plen);
    a.pq_verify(96 + plen);
    a.copy_pk(1);
    a.copy_sig(plen + SIG as u64);
    a.pq_verify(96 + plen);
    a.ecdsa_if_hybrid(96 + plen, plen + 2 * SIG as u64);
    a.store_key(1);
    a.nonce_inc();
    a.op(&[STOP]);

    // 4 dormant: op family C E
    a.label("dorm").op(&[POP]);
    a.mode_below_two();
    a.size_check(34 + EC as u64, false);
    a.family_ok(1);
    a.build_m(34);
    a.ecdsa_check(96 + 34, 34);
    a.n(1)
        .op(&[CALLDATALOAD])
        .n(248)
        .op(&[SHR])
        .n(0x10)
        .op(&[ADD, DUP1, SLOAD]); // [slot, cur]
    a.op(&[DUP1, ISZERO]).jumpi("first");
    a.n(2).op(&[CALLDATALOAD, EQ]).jumpi("same");
    a.n(1)
        .op(&[CALLDATALOAD])
        .n(248)
        .op(&[SHR])
        .n(0x20)
        .op(&[ADD, DUP1, SLOAD])
        .jumpi("same");
    a.n(1)
        .op(&[CALLDATALOAD])
        .n(248)
        .op(&[SHR])
        .n(0x20)
        .op(&[ADD, NUMBER, SWAP1, SSTORE]);
    a.jump("same");
    a.label("first")
        .op(&[POP])
        .n(2)
        .op(&[CALLDATALOAD, SWAP1, SSTORE])
        .jump("end");
    a.label("same").op(&[POP]);
    a.label("end").nonce_inc();
    a.op(&[STOP]);

    // 5 reveal: op family alg_id pk P(pk)
    let rlen = 4 + PK as u64;
    a.label("rev").op(&[POP]);
    a.mode_is_zero();
    a.size_check(rlen + SIG as u64, false);
    a.family_ok(1);
    a.n(rlen - 2).n(2).n(0).op(&[CALLDATACOPY]); // alg_id || pk
    a.n(rlen - 2).n(0).op(&[KECCAK]);
    a.n(1)
        .op(&[CALLDATALOAD])
        .n(248)
        .op(&[SHR])
        .n(0x10)
        .op(&[ADD, SLOAD, EQ, ISZERO])
        .jumpi("fail");
    a.build_m(rlen);
    a.copy_pk(4);
    a.copy_sig(rlen);
    a.pq_verify(96 + rlen);
    a.store_key(4);
    a.n(2).n(1).op(&[SSTORE]);
    a.nonce_inc();
    a.op(&[STOP]);
    a.done()
}

// ------------------------------------------------------------------ harness

struct Keys {
    pk: Vec<u8>,
    sk: ml_dsa_65::PrivateKey,
}

fn pq_key(seed: u8) -> Keys {
    let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&[seed; 32]);
    Keys {
        pk: pk.into_bytes().to_vec(),
        sk,
    }
}

fn ecdsa_addr(sk: &SigningKey) -> Address {
    let p = sk.verifying_key().to_encoded_point(false);
    Address::from_slice(&keccak256(&p.as_bytes()[1..])[12..])
}

fn pq_sign(k: &Keys, m: &[u8]) -> Vec<u8> {
    k.sk.try_sign(m, &[]).unwrap().to_vec()
}

fn ecdsa_sign(sk: &SigningKey, m: &[u8]) -> Vec<u8> {
    let (sig, rec) = sk
        .sign_prehash_recoverable(keccak256(m).as_slice())
        .unwrap();
    let mut o = sig.to_bytes().to_vec();
    o.push(27 + rec.to_byte());
    o
}

fn word(v: u64) -> [u8; 32] {
    U256::from(v).to_be_bytes::<32>()
}

/// `M = chain_id || account || nonce || prefix`.
fn msg(chain: u64, nonce: u64, prefix: &[u8]) -> Vec<u8> {
    [
        &word(chain)[..],
        ACCT.into_word().as_slice(),
        &word(nonce),
        prefix,
    ]
    .concat()
}

/// What to sign a calldata prefix with: PQ signers in order, then an optional ECDSA signer.
struct Auth<'a> {
    pq: Vec<&'a Keys>,
    ec: Option<&'a SigningKey>,
    chain: u64,
}

fn auth<'a>(pq: &[&'a Keys], ec: Option<&'a SigningKey>) -> Auth<'a> {
    Auth {
        pq: pq.to_vec(),
        ec,
        chain: CHAIN_ID,
    }
}

struct World {
    db: CacheDB<EmptyDB>,
    relayer_nonce: u64,
    spec: xone_chainspec::ChainSpec,
    log: Vec<(String, u64)>,
}

impl World {
    fn new(owner: Address) -> Self {
        let mut db = CacheDB::new(EmptyDB::default());
        db.insert_account_info(
            RELAYER,
            AccountInfo {
                balance: U256::from(10u64).pow(U256::from(21)),
                ..Default::default()
            },
        );
        let code = Bytecode::new_raw(Bytes::from(account_code()));
        db.insert_account_info(
            ACCT,
            AccountInfo {
                balance: U256::from(10u64).pow(U256::from(20)),
                code_hash: code.hash_slow(),
                code: Some(code),
                nonce: 1,
                ..Default::default()
            },
        );
        db.insert_account_storage(ACCT, U256::ZERO, owner.into_word().into())
            .unwrap();
        db.insert_account_info(
            TO,
            AccountInfo {
                balance: U256::from(1),
                ..Default::default()
            },
        );
        Self {
            db,
            relayer_nonce: 0,
            spec: xone_chainspec::mainnet(),
            log: vec![],
        }
    }

    fn slot(&self, s: u64) -> U256 {
        self.db
            .cache
            .accounts
            .get(&ACCT)
            .and_then(|a| a.storage.get(&U256::from(s)).copied())
            .unwrap_or_default()
    }

    fn key(&self) -> Vec<u8> {
        (0..61)
            .flat_map(|i| self.slot(KEY_SLOT + i).to_be_bytes::<32>())
            .collect()
    }

    fn nonce(&self) -> u64 {
        self.slot(2).to::<u64>()
    }

    fn to_balance(&self) -> U256 {
        self.db.cache.accounts.get(&TO).unwrap().info.balance
    }

    /// Sign `prefix` as the account's next operation.
    fn cd(&self, prefix: &[u8], a: &Auth) -> Vec<u8> {
        let m = msg(a.chain, self.nonce(), prefix);
        let mut cd = prefix.to_vec();
        for k in &a.pq {
            cd.extend(pq_sign(k, &m));
        }
        if let Some(e) = a.ec {
            cd.extend(ecdsa_sign(e, &m));
        }
        cd
    }

    /// Run one transaction; commit it when it succeeds. Returns the gas used on success.
    fn run(&mut self, name: &str, calldata: Vec<u8>) -> Option<u64> {
        let block = XdcBlock {
            number: BLOCK,
            gas_limit: 50_000_000,
            difficulty: U256::from(1),
            base_fee: Some(12_500_000_000),
            prevrandao: Some(B256::ZERO),
            ..Default::default()
        };
        let mut evm = build_evm(self.db.clone(), &self.spec, &block, None).unwrap();
        // the one harness-side change: the row of this block with the devnet verify precompile on
        let r = rules_at(&self.spec, block.number, block.timestamp, block.difficulty).unwrap();
        let live = row(&self.spec, &r, block.number);
        assert!(!live.pq_devnet, "no chain row has the PQ precompile");
        evm.precompiles = XdcPrecompiles::new(&PrecompileRow {
            pq_devnet: true,
            ..live
        });
        evm.ctx.tx = TxEnv {
            caller: RELAYER,
            kind: TxKind::Call(ACCT),
            data: calldata.into(),
            gas_limit: 10_000_000,
            gas_price: 12_500_000_000,
            nonce: self.relayer_nonce,
            chain_id: Some(CHAIN_ID),
            ..Default::default()
        };
        let res = XdcHandler::default().run(&mut evm).unwrap();
        if !res.is_success() {
            return None;
        }
        let gas = res.tx_gas_used();
        let state = evm.ctx.journaled_state.finalize();
        self.db.commit(state);
        self.relayer_nonce += 1;
        println!("gas {name}: {gas}");
        self.log.push((name.to_owned(), gas));
        Some(gas)
    }

    fn ok(&mut self, name: &str, cd: Vec<u8>) -> u64 {
        self.run(name, cd).unwrap_or_else(|| panic!("{name}"))
    }

    fn refused(&mut self, name: &str, cd: Vec<u8>) {
        let before = (self.nonce(), self.key(), self.slot(1), self.slot(0x11));
        assert!(self.run(name, cd).is_none(), "{name} was accepted");
        assert_eq!(
            before,
            (self.nonce(), self.key(), self.slot(1), self.slot(0x11))
        );
    }
}

fn big_stack(f: fn()) {
    std::thread::Builder::new()
        .stack_size(64 << 20)
        .spawn(f)
        .unwrap()
        .join()
        .unwrap();
}

fn flip(mut v: Vec<u8>, at: usize) -> Vec<u8> {
    v[at] ^= 1;
    v
}

fn pre_register(pk: &[u8]) -> Vec<u8> {
    [&[1u8][..], pk].concat()
}

fn pre_spend(value: u64) -> Vec<u8> {
    [&[2u8][..], TO.into_word().as_slice(), &word(value)].concat()
}

fn pre_rotate(pk: &[u8]) -> Vec<u8> {
    [&[3u8][..], pk].concat()
}

fn pre_dormant(family: u8, c: B256) -> Vec<u8> {
    [&[4u8, family][..], c.as_slice()].concat()
}

fn commitment(alg: u16, pk: &[u8]) -> B256 {
    keccak256([&alg.to_be_bytes()[..], pk].concat())
}

fn pre_reveal(family: u8, alg: u16, pk: &[u8]) -> Vec<u8> {
    [&[5u8, family][..], &alg.to_be_bytes(), pk].concat()
}

// ------------------------------------------------------------------ tests

#[test]
fn the_precompile_is_not_in_any_chain_row() {
    let spec = xone_chainspec::mainnet();
    let r = rules_at(&spec, BLOCK, 0, U256::from(1)).unwrap();
    assert!(!row(&spec, &r, BLOCK).pq_devnet);
}

/// register, spend with ECDSA and PQ, mode 3 rotation, refusals.
#[test]
fn register_spend_and_rotate() {
    big_stack(|| {
        let ec = SigningKey::from_bytes(&[3u8; 32].into()).unwrap();
        let other_ec = SigningKey::from_bytes(&[4u8; 32].into()).unwrap();
        let (a, b, x) = (pq_key(1), pq_key(2), pq_key(9));
        let mut w = World::new(ecdsa_addr(&ec));
        let value = 1_000_000_000_000_000_000u64;

        // a classical account has nothing to spend with yet: the spend op needs a registered key
        let cd = w.cd(&pre_spend(value), &auth(&[&a], Some(&ec)));
        w.refused("spend before register", cd);

        // register: wrong ECDSA owner, key without possession proof (the PQ sig by another key)
        let pre = pre_register(&a.pk);
        let cd = w.cd(&pre, &auth(&[&a], Some(&other_ec)));
        w.refused("register, ECDSA by a stranger", cd);
        let cd = w.cd(&pre, &auth(&[&x], Some(&ec)));
        w.refused("register, PQ signature by another key", cd);
        let cd = w.cd(
            &pre,
            &Auth {
                chain: 51,
                ..auth(&[&a], Some(&ec))
            },
        );
        w.refused("register, chain id 51 in the digest", cd);
        let cd = w.cd(&pre, &auth(&[&a], None));
        w.refused("register without the ECDSA part", cd);
        let cd = w.cd(&pre, &auth(&[&a], Some(&ec)));
        w.ok(
            "register (mode 0 to hybrid, 1,952 B key stored)",
            cd.clone(),
        );
        assert_eq!(w.key(), a.pk);
        assert_eq!(w.slot(1), U256::from(1));
        w.refused("register, replay", cd);
        let cd = w.cd(&pre_register(&b.pk), &auth(&[&b], Some(&ec)));
        w.refused("register again", cd);

        // spend needs ECDSA AND PQ
        let pre = pre_spend(value);
        let good = w.cd(&pre, &auth(&[&a], Some(&ec)));
        w.refused("spend, PQ part missing", w.cd(&pre, &auth(&[], Some(&ec))));
        w.refused("spend, ECDSA part missing", w.cd(&pre, &auth(&[&a], None)));
        w.refused(
            "spend, ECDSA by a stranger",
            w.cd(&pre, &auth(&[&a], Some(&other_ec))),
        );
        w.refused(
            "spend, PQ by another key",
            w.cd(&pre, &auth(&[&x], Some(&ec))),
        );
        w.refused(
            "spend, chain id 51",
            w.cd(
                &pre,
                &Auth {
                    chain: 51,
                    ..auth(&[&a], Some(&ec))
                },
            ),
        );
        w.refused("spend, value tampered", flip(good.clone(), 64));
        w.refused("spend, recipient tampered", flip(good.clone(), 32));
        w.refused("spend, PQ signature tampered", flip(good.clone(), 100));
        w.refused("spend, ECDSA tampered", flip(good.clone(), 65 + SIG + 3));
        w.refused("spend, trailing byte", [good.clone(), vec![0]].concat());
        w.ok("spend (ECDSA and ML-DSA-65, 1 XDC)", good.clone());
        assert_eq!(w.to_balance(), U256::from(value) + U256::from(1));
        w.refused("spend, replay", good);
        assert_eq!(w.nonce(), 2);

        // mode 3 rotation: current PQ + new PQ + ECDSA, full new key stored
        let pre = pre_rotate(&b.pk);
        w.refused(
            "rotate, new key without proof of possession",
            w.cd(&pre, &auth(&[&a, &x], Some(&ec))),
        );
        w.refused(
            "rotate, current key signs twice (no proof for B)",
            w.cd(&pre, &auth(&[&a, &a], Some(&ec))),
        );
        w.refused(
            "rotate, stranger holds the old key",
            w.cd(&pre, &auth(&[&x, &b], Some(&ec))),
        );
        w.refused("rotate, ECDSA missing", w.cd(&pre, &auth(&[&a, &b], None)));
        w.refused(
            "rotate, ECDSA by a stranger",
            w.cd(&pre, &auth(&[&a, &b], Some(&other_ec))),
        );
        let rot = w.cd(&pre, &auth(&[&a, &b], Some(&ec)));
        w.refused("rotate, new key tampered", flip(rot.clone(), 10));
        w.ok(
            "rotate A to B (mode 3: P(old) P(new) E, 1,952 B stored)",
            rot.clone(),
        );
        assert_eq!(w.key(), b.pk);
        assert_eq!(w.slot(1), U256::from(1), "the account stays hybrid");
        w.refused("rotate, replay", rot);

        // the old key is refused, the new one spends
        let pre = pre_spend(value);
        w.refused(
            "spend with the old key after rotation",
            w.cd(&pre, &auth(&[&a], Some(&ec))),
        );
        w.refused(
            "old key cannot rotate again",
            w.cd(&pre_rotate(&a.pk), &auth(&[&a, &a], Some(&ec))),
        );
        let cd = w.cd(&pre, &auth(&[&b], Some(&ec)));
        w.ok("spend with the new key", cd);
        assert_eq!(w.to_balance(), U256::from(2 * value) + U256::from(1));
        assert_eq!(w.nonce(), 4);
    });
}

/// dormant commitment, contest, reveal and recovery with the committed key, refusals.
#[test]
fn dormant_commitment_and_recovery() {
    big_stack(|| {
        let ec = SigningKey::from_bytes(&[3u8; 32].into()).unwrap();
        let other_ec = SigningKey::from_bytes(&[4u8; 32].into()).unwrap();
        let (backup, forged, x) = (pq_key(5), pq_key(6), pq_key(9));
        let mut w = World::new(ecdsa_addr(&ec));
        let c = commitment(2, &backup.pk);
        let none = auth(&[], Some(&ec));

        // write: ECDSA only, chain id in the digest, family 1 or 2
        let pre = pre_dormant(1, c);
        w.refused(
            "dormant write, ECDSA by a stranger",
            w.cd(&pre, &auth(&[], Some(&other_ec))),
        );
        w.refused(
            "dormant write, chain id 51",
            w.cd(
                &pre,
                &Auth {
                    chain: 51,
                    ..auth(&[], Some(&ec))
                },
            ),
        );
        w.refused("dormant write, family 0", w.cd(&pre_dormant(0, c), &none));
        w.refused("dormant write, family 3", w.cd(&pre_dormant(3, c), &none));
        let cd = w.cd(&pre, &none);
        w.refused("dormant write, C tampered", flip(cd.clone(), 10));
        w.ok("dormant write (first, 32 B record)", cd.clone());
        assert_eq!(w.slot(0x11), U256::from_be_bytes(c.0));
        assert_eq!(w.slot(0x21), U256::ZERO);
        assert_eq!(w.slot(1), U256::ZERO, "the account stays classical");
        w.refused("dormant write, replay", cd);

        // the same C again is a no-op, a different C only sets contested_at
        let cd = w.cd(&pre, &none);
        w.ok("dormant write (same C again, no-op)", cd);
        assert_eq!(w.slot(0x21), U256::ZERO);
        let c2 = commitment(2, &forged.pk);
        let cd = w.cd(&pre_dormant(1, c2), &none);
        w.ok("dormant write (different C, sets contested_at)", cd);
        assert_eq!(w.slot(0x11), U256::from_be_bytes(c.0), "the first C stands");
        assert_eq!(w.slot(0x21), U256::from(BLOCK));
        assert_eq!(w.slot(0x12), U256::ZERO, "families are separate");

        // reveal: wrong pk, wrong family, wrong alg id, tampering
        let good = pre_reveal(1, 2, &backup.pk);
        w.refused(
            "reveal, a pk the owner never committed",
            w.cd(&pre_reveal(1, 2, &forged.pk), &auth(&[&forged], None)),
        );
        w.refused(
            "reveal, the committed family is 1, not 2",
            w.cd(&pre_reveal(2, 2, &backup.pk), &auth(&[&backup], None)),
        );
        w.refused(
            "reveal, alg id 3 is not in the commitment",
            w.cd(&pre_reveal(1, 3, &backup.pk), &auth(&[&backup], None)),
        );
        w.refused(
            "reveal, signature by another key",
            w.cd(&good, &auth(&[&x], None)),
        );
        w.refused(
            "reveal, chain id 51",
            w.cd(
                &good,
                &Auth {
                    chain: 51,
                    ..auth(&[&backup], None)
                },
            ),
        );
        let rev = w.cd(&good, &auth(&[&backup], None));
        w.refused("reveal, signature tampered", flip(rev.clone(), 2000));
        w.refused("reveal, key tampered", flip(rev.clone(), 100));
        w.refused("reveal, trailing byte", [rev.clone(), vec![0]].concat());
        w.ok(
            "reveal and recovery (PQ only, 1,952 B stored, mode 2)",
            rev.clone(),
        );
        assert_eq!(w.key(), backup.pk);
        assert_eq!(w.slot(1), U256::from(2));
        w.refused("reveal, replay", rev);
        w.refused("reveal again", w.cd(&good, &auth(&[&backup], None)));

        // recovered, pq-only: spends with the committed key alone, nothing else
        let value = 1_000_000_000_000_000_000u64;
        let pre = pre_spend(value);
        w.refused(
            "pq-only spend, ECDSA part is refused as extra bytes",
            w.cd(&pre, &auth(&[&backup], Some(&ec))),
        );
        w.refused(
            "pq-only spend, PQ by the forged key",
            w.cd(&pre, &auth(&[&forged], None)),
        );
        w.refused(
            "dormant write after recovery",
            w.cd(&pre_dormant(2, c), &none),
        );
        let cd = w.cd(&pre, &auth(&[&backup], None));
        w.ok("pq-only spend (ML-DSA-65 alone)", cd);
        assert_eq!(w.to_balance(), U256::from(value) + U256::from(1));
        // and rotates with the current key alone
        let next = pq_key(7);
        let cd = w.cd(&pre_rotate(&next.pk), &auth(&[&backup, &next], None));
        w.ok("pq-only rotate (P(old) P(new), no ECDSA)", cd);
        assert_eq!(w.key(), next.pk);
        assert_eq!(w.slot(1), U256::from(2));
    });
}
