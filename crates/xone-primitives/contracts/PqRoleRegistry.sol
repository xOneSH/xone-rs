// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity 0.8.28;

/// Devnet only (slice 2): the masternode PQ role-key registry, a genesis predeploy at
/// 0x0000000000000000000000000000000000005051. No named network has it.
/// Storage layout and validity rules: docs/pq/proposals/validators-qc-tc.md section 3.1, read by
/// `xone_primitives::pq_registry::read`.
/// NOT YET COMPILED: no runtime is embedded and no genesis installs this code. The pinned output
/// (solc 0.8.28, `--optimize --optimize-runs 200 --evm-version paris --bin-runtime
/// --metadata-hash none`; paris so no PUSH0 or MCOPY is needed on any devnet row), with the sha256
/// of this file and of the runtime hex, comes with the V-B10 to V-B13 tests in xone-evm.
///
/// - The ECDSA key is `msg.sender`: only the validator itself changes its own roles.
/// - Every change carries a proof of possession or an authorisation checked by STATICCALL to the
///   ML-DSA-65 verify precompile 0x0113 (live only in a `pq_devnet` precompile row).
/// - Change authority: the first registration of a role needs ECDSA and the new-key proof. After
///   it, a rotation needs ECDSA, the CURRENT key's signature and the new-key proof; a revocation
///   needs ECDSA and the current key's signature. A role with no open record (revoked) stays
///   revoked: register and rotate both refuse it.
/// - A change takes effect at `targetEpoch()`, the first epoch whose gap snapshot sees it. At
///   most one change per validator and role per target epoch.
/// - Epochs here are the block-number index `xone_primitives::pq_registry::epoch_index` of the
///   epoch-switch block (`switch_block / epoch`), not the XDPoS v2 round epoch: the EVM sees no
///   round, and two v2 switches in one block window read the same gap snapshot. The consensus
///   reader (`registry_keys`) takes the same index.
///
/// Signed bytes (both proofs): `u8(len(tag)) || tag || u64be(chain_id) || abi.encode(registry,
/// validator, role, op, target_epoch, keccak256(current_key) or 0, keccak256(new_key) or 0)`,
/// tag `xone/pq-role-pop` for the new key and `xone/pq-role-change` for the current key; op is
/// 0 register, 1 rotate, 2 revoke. The registry address stands in for the genesis hash, which
/// the EVM cannot read.
contract PqRoleRegistry {
    uint256 private constant ALG_MLDSA65 = 2;
    uint256 private constant KEY_LEN = 1952;
    uint256 private constant KEY_WORDS = 61;
    uint256 private constant SIG_LEN = 3309;
    address private constant MLDSA65 = address(0x0113);
    // Slots 0 and 1 hold the epoch length and the gap in a devnet genesis; zero reads as 900 / 450.
    uint256 private constant EPOCH_SLOT = 0;
    uint256 private constant GAP_SLOT = 1;
    // Record index 2 of (validator, role) holds the target epoch of the last change.
    uint256 private constant LAST_CHANGE = 2;

    error BadRole();
    error BadKey();
    error BadProof();
    error AlreadyRegistered();
    error NoCurrentKey();
    error OneChangePerEpoch();

    /// The epoch a change sent in this block takes effect in. Epoch `e` is blocks
    /// `[e * epoch, (e + 1) * epoch)`; its signer set is read at block `e * epoch - gap`.
    function targetEpoch() public view returns (uint64) {
        uint256 epoch = _param(EPOCH_SLOT, 900);
        uint256 gap = _param(GAP_SLOT, 450);
        return uint64((block.number + gap - 1) / epoch + 1);
    }

    function register(uint8 role, bytes calldata key, bytes calldata pop) external {
        (uint256 base0, uint256 target) = _begin(role, key.length);
        if (_head(base0) != 0 || _head(_base(msg.sender, role, 1)) != 0) revert AlreadyRegistered();
        _check(key, pop, "xone/pq-role-pop", _statement(role, 0, target, 0, keccak256(key)));
        _write(base0, target, key);
    }

    function rotate(uint8 role, bytes calldata key, bytes calldata pop, bytes calldata auth) external {
        (, uint256 target) = _begin(role, key.length);
        (uint256 cur, uint256 next) = _open(role);
        bytes memory current = _key(cur);
        bytes memory st = _statement(role, 1, target, keccak256(current), keccak256(key));
        _check(key, pop, "xone/pq-role-pop", st);
        _check(current, auth, "xone/pq-role-change", st);
        _end(cur, target);
        _write(next, target, key);
    }

    function revoke(uint8 role, bytes calldata auth) external {
        (, uint256 target) = _begin(role, KEY_LEN);
        (uint256 cur,) = _open(role);
        bytes memory current = _key(cur);
        _check(current, auth, "xone/pq-role-change", _statement(role, 2, target, keccak256(current), 0));
        _end(cur, target);
    }

    function _param(uint256 slot, uint256 dflt) private view returns (uint256 v) {
        assembly {
            v := sload(slot)
        }
        if (v == 0) v = dflt;
    }

    /// Role and key checks and the one-change-per-epoch rule; records the change.
    function _begin(uint8 role, uint256 keyLen) private returns (uint256 base0, uint256 target) {
        if (role > 3) revert BadRole();
        if (keyLen != KEY_LEN) revert BadKey();
        target = targetEpoch();
        uint256 last = _base(msg.sender, role, LAST_CHANGE);
        if (_head(last) == target) revert OneChangePerEpoch();
        assembly {
            sstore(last, target)
        }
        base0 = _base(msg.sender, role, 0);
    }

    /// `keccak256(keccak256(validator_word || role) || k)`.
    function _base(address v, uint8 role, uint256 k) private pure returns (uint256 s) {
        assembly {
            mstore(0, v)
            mstore(32, role)
            mstore(0, keccak256(0, 64))
            mstore(32, k)
            s := keccak256(0, 64)
        }
    }

    function _head(uint256 base) private view returns (uint256 h) {
        assembly {
            h := sload(base)
        }
    }

    /// The open record (present, `valid_to_epoch == 0`) and the other record's base.
    function _open(uint8 role) private view returns (uint256 cur, uint256 other) {
        uint256 b0 = _base(msg.sender, role, 0);
        uint256 b1 = _base(msg.sender, role, 1);
        uint256 h0 = _head(b0);
        uint256 h1 = _head(b1);
        if (h0 != 0 && uint64(h0) == 0) return (b0, b1);
        if (h1 != 0 && uint64(h1) == 0) return (b1, b0);
        revert NoCurrentKey();
    }

    function _key(uint256 base) private view returns (bytes memory k) {
        k = new bytes(KEY_LEN);
        for (uint256 i = 0; i < KEY_WORDS; i++) {
            assembly {
                mstore(add(k, mul(add(i, 1), 32)), sload(add(base, add(i, 1))))
            }
        }
    }

    function _write(uint256 base, uint256 target, bytes calldata key) private {
        uint256 head = (ALG_MLDSA65 << 128) | (target << 64);
        assembly {
            sstore(base, head)
        }
        for (uint256 i = 0; i < KEY_WORDS; i++) {
            assembly {
                sstore(add(base, add(i, 1)), calldataload(add(key.offset, mul(i, 32))))
            }
        }
    }

    /// Sets `valid_to_epoch` of the record at `base`.
    function _end(uint256 base, uint256 target) private {
        uint256 head = (_head(base) & ~uint256(type(uint64).max)) | target;
        assembly {
            sstore(base, head)
        }
    }

    function _statement(uint8 role, uint8 op, uint256 target, bytes32 cur, bytes32 next)
        private
        view
        returns (bytes memory)
    {
        return abi.encode(address(this), msg.sender, role, op, target, cur, next);
    }

    /// `sig` by `pk` over the framed statement, through 0x0113. No precompile there (any non
    /// devnet row) returns no data and fails closed.
    function _check(bytes memory pk, bytes calldata sig, string memory tag, bytes memory st) private view {
        // 0x0113 splits `pk ++ sig ++ msg` at fixed lengths: another length would shift the message
        if (sig.length != SIG_LEN) revert BadProof();
        bytes memory input =
            abi.encodePacked(pk, sig, uint8(bytes(tag).length), tag, uint64(block.chainid), st);
        (bool ok, bytes memory out) = MLDSA65.staticcall(input);
        if (!ok || out.length != 32 || uint256(bytes32(out)) != 1) revert BadProof();
    }
}
