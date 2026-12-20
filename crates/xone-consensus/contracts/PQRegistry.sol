// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity 0.8.28;

import {PQOwnerVault} from "./PQOwnerVault.sol";

/// Devnet only: standalone Option A1 PQRegistry at 0x000000000000000000000000000000000000009b
/// (XDPoS PQ Consensus v0.5 Section 6.5; spec/consensus/pq-registry-a1.md).
/// Coexists beside an untouched XDCValidator at 0x88; holds PQ key bindings only, never funds.
///
/// Fixed storage slots 0..=9 (do not reorder):
///   0: packed config (epochLen[0..63], gapLen[64..127], freezeBlock[128..191], deadline1Block[192..255])
///   1: ownerPqHash[owner]         (write-once via ECDSA pre-freeze; PQ-only rotation thereafter)
///   2: voterPqHash[voter]         (write-once via ECDSA pre-freeze; PQ-only rotation thereafter)
///   3: candidates[candidate]      (6-slot CandidateRecord)
///   4: nonces[subject]            (monotonic replay nonce)
///   5: vaults[candidate]          (Stage-3 PQOwnerVault address)
///   6: retiredKeys[keyHash]       (globally retired key hashes; cannot be re-registered)
///   7: pqKeysRoot[epoch]          (per-epoch active-key Merkle root)
///   8: latestCommittedEpoch       (watermark)
///   9: exitBridgeNonces[owner]    (Exit Path 2 nonce)
///
/// Side-channel note: all inputs and 0x0101 STATICCALLs are public on-chain data; off-chain
/// signers must use constant-time ML-DSA / XMSS implementations and isolate XMSS PoP leaf 0.
contract PQRegistry {
    address private constant VALIDATOR_0X88 = address(0x88);
    /// Gas forwarded to the read-only 0x88 ownerToCandidate lookup; far above its cost.
    uint256 private constant LEGACY_0X88_LOOKUP_GAS = 50_000;
    address private constant PQ_VERIFY = address(0x0101);
    uint16 private constant SCHEME_XMSS = 0x0006;
    uint16 private constant SCHEME_XMSS_160 = 0x0016;

    struct CandidateRecord {
        uint256 activeHeader;
        bytes32 activeKeyHash;
        uint256 pendingHeader;
        bytes32 pendingKeyHash;
        bytes activePk;
        bytes pendingPk;
    }

    struct RegisterCandidateArgs {
        address candidate;
        uint16 candSchemeId;
        bytes candPk;
        bytes candPopSig;
        uint8 candEcdsaV;
        bytes32 candEcdsaR;
        bytes32 candEcdsaS;
        uint16 ownerSchemeId;
        bytes ownerPk;
        bytes ownerPqSig;
    }

    struct RotateKeyArgs {
        address subject;
        uint16 oldSchemeId;
        bytes oldPk;
        bytes oldPqSig;
        uint16 newSchemeId;
        bytes newPk;
        bytes newPopSig;
    }

    struct RotateCandidateArgs {
        address candidate;
        uint16 newSchemeId;
        bytes newPk;
        bytes newPopSig;
        uint16 ownerSchemeId;
        bytes ownerPk;
        bytes ownerPqSig;
    }

    // Fixed storage slots 0..=9
    uint256 private configWord; // slot 0
    mapping(address => bytes32) public ownerPqHash; // slot 1
    mapping(address => bytes32) public voterPqHash; // slot 2
    mapping(address => CandidateRecord) private candidates; // slot 3
    mapping(address => uint64) public nonces; // slot 4
    mapping(address => address) public vaults; // slot 5
    mapping(bytes32 => bool) public retiredKeys; // slot 6
    mapping(uint64 => bytes32) public pqKeysRoot; // slot 7
    uint64 public latestCommittedEpoch; // slot 8
    mapping(address => uint64) public exitBridgeNonces; // slot 9
    mapping(address => bool) public legacyOwnerBound; // slot 10: bound via pre-freeze registerOwnerPQ
    mapping(address => bool) public isVault; // slot 11: deployed PQOwnerVault addresses
    mapping(address => uint64) public ownerNonces; // slot 12: owner key registration & rotation nonce
    mapping(address => uint64) public voterNonces; // slot 13: voter key registration & rotation nonce

    error EcdsaFrozen();
    error AlreadyRegistered();
    error NotRegistered();
    error CandidateRetired();
    error SameKey();
    error BadScheme();
    error BadKey();
    error KeyRetired();
    error UnknownCandidate();
    error OwnerNotRegistered();
    error OwnerKeyMismatch();
    error KeyMismatch();
    error BadEcdsaSig();
    error BadPqProof();
    error BadPopLeaf();

    /// True once block.number reaches the configured ECDSA freeze block (0 = never).
    function frozen() public view returns (bool) {
        uint64 f = uint64(configWord >> 128);
        return f != 0 && block.number >= f;
    }

    /// Next epoch whose gap snapshot observes a change sent in this block.
    function targetEpoch() public view returns (uint64) {
        uint256 epoch = uint64(configWord);
        if (epoch == 0) epoch = 900;
        uint256 gap = uint64(configWord >> 64);
        if (gap == 0) gap = 450;
        return uint64((block.number + gap - 1) / epoch + 1);
    }

    /// Write-once cold owner PQ key registration via ECDSA (pre-freeze only).
    function registerOwnerPQ(uint16 schemeId, bytes calldata pk, bytes calldata popSig) external {
        _notFrozen();
        if (ownerPqHash[msg.sender] != bytes32(0)) revert AlreadyRegistered();
        bytes32 kh = _checkKey(schemeId, pk);
        uint64 nonce = ownerNonces[msg.sender]++;
        bytes32 d = _digest("XDC-PQ-V05-REG-OWNER", msg.sender, nonce, abi.encode(schemeId, kh));
        _verifyPq(schemeId, pk, d, popSig);
        ownerPqHash[msg.sender] = kh;
        legacyOwnerBound[msg.sender] = true;
    }

    /// Write-once voter PQ key registration via ECDSA (pre-freeze only).
    function registerVoterPQ(uint16 schemeId, bytes calldata pk, bytes calldata popSig) external {
        _notFrozen();
        if (voterPqHash[msg.sender] != bytes32(0)) revert AlreadyRegistered();
        bytes32 kh = _checkKey(schemeId, pk);
        uint64 nonce = voterNonces[msg.sender]++;
        bytes32 d = _digest("XDC-PQ-V05-REG-VOTER", msg.sender, nonce, abi.encode(schemeId, kh));
        _verifyPq(schemeId, pk, d, popSig);
        voterPqHash[msg.sender] = kh;
    }

    /// 3-signature candidate PQ key registration (read-only 0x88 owner check; pre-freeze only):
    /// 1) candidate ECDSA co-signature, 2) candidate PQ PoP (XMSS leaf 0), 3) cold owner PQ consent.
    function registerCandidatePQ(RegisterCandidateArgs calldata a) external {
        _notFrozen();
        CandidateRecord storage rec = candidates[a.candidate];
        if (rec.activeKeyHash != bytes32(0) || ((rec.activeHeader >> 80) & 1) != 0) {
            revert AlreadyRegistered();
        }
        _checkOwnerKey(_candidateOwner(a.candidate), a.ownerSchemeId, a.ownerPk);
        bytes32 candKh = _checkKey(a.candSchemeId, a.candPk);
        _checkPopLeaf(a.candSchemeId, a.candPopSig);
        uint64 nonce = nonces[a.candidate]++;
        bytes memory payload = abi.encode(a.candSchemeId, candKh);

        // 1. Candidate ECDSA co-signature
        bytes32 dEcdsa = _digest("XDC-PQ-V05-REG-CAND-ECDSA", a.candidate, nonce, payload);
        address recov = ecrecover(dEcdsa, a.candEcdsaV, a.candEcdsaR, a.candEcdsaS);
        if (recov == address(0) || recov != a.candidate) revert BadEcdsaSig();

        // 2. Candidate PQ proof-of-possession
        bytes32 dPop = _digest("XDC-PQ-V05-REG-CAND-POP", a.candidate, nonce, payload);
        _verifyPq(a.candSchemeId, a.candPk, dPop, a.candPopSig);

        // 3. Cold owner PQ consent
        bytes32 dOwner = _digest("XDC-PQ-V05-REG-CAND-OWNER", a.candidate, nonce, payload);
        _verifyPq(a.ownerSchemeId, a.ownerPk, dOwner, a.ownerPqSig);

        uint64 act = targetEpoch();
        rec.activeHeader = uint256(a.candSchemeId) | (uint256(act) << 16);
        rec.activeKeyHash = candKh;
        rec.activePk = a.candPk;
    }

    /// PQ-only cold owner key rotation (operational before, at, and after freezeBlock; zero ECDSA).
    function rotateOwnerPQ(RotateKeyArgs calldata a) external {
        bytes32 oldKh = ownerPqHash[a.subject];
        if (oldKh == bytes32(0)) revert NotRegistered();
        if (keccak256(abi.encode(a.oldSchemeId, a.oldPk)) != oldKh) revert KeyMismatch();
        bytes32 newKh = _checkKey(a.newSchemeId, a.newPk);
        if (newKh == oldKh) revert SameKey();

        uint64 nonce = ownerNonces[a.subject]++;
        bytes memory payload = abi.encode(a.newSchemeId, newKh);
        _verifyPq(a.oldSchemeId, a.oldPk, _digest("XDC-PQ-V05-ROT-OWNER", a.subject, nonce, payload), a.oldPqSig);
        _verifyPq(a.newSchemeId, a.newPk, _digest("XDC-PQ-V05-POP-OWNER", a.subject, nonce, payload), a.newPopSig);

        retiredKeys[oldKh] = true;
        ownerPqHash[a.subject] = newKh;
    }

    /// PQ-only voter key rotation (operational before, at, and after freezeBlock; zero ECDSA).
    function rotateVoterPQ(RotateKeyArgs calldata a) external {
        bytes32 oldKh = voterPqHash[a.subject];
        if (oldKh == bytes32(0)) revert NotRegistered();
        if (keccak256(abi.encode(a.oldSchemeId, a.oldPk)) != oldKh) revert KeyMismatch();
        bytes32 newKh = _checkKey(a.newSchemeId, a.newPk);
        if (newKh == oldKh) revert SameKey();

        uint64 nonce = voterNonces[a.subject]++;
        bytes memory payload = abi.encode(a.newSchemeId, newKh);
        _verifyPq(a.oldSchemeId, a.oldPk, _digest("XDC-PQ-V05-ROT-VOTER", a.subject, nonce, payload), a.oldPqSig);
        _verifyPq(a.newSchemeId, a.newPk, _digest("XDC-PQ-V05-POP-VOTER", a.subject, nonce, payload), a.newPopSig);

        retiredKeys[oldKh] = true;
        voterPqHash[a.subject] = newKh;
    }

    /// Current epoch of this block.
    function currentEpoch() public view returns (uint64) {
        uint256 epoch = uint64(configWord);
        if (epoch == 0) epoch = 900;
        return uint64(block.number / epoch);
    }

    /// Promote a pending candidate key whose activation epoch has arrived: the superseded
    /// active key is written to retiredKeys (slot 6) and the pending key becomes active.
    function _activatePending(CandidateRecord storage rec) private {
        if (rec.pendingKeyHash == bytes32(0)) return;
        if (uint64(rec.pendingHeader >> 16) > currentEpoch()) return;
        if (rec.activeKeyHash != bytes32(0)) {
            retiredKeys[rec.activeKeyHash] = true;
        }
        rec.activeHeader = rec.pendingHeader;
        rec.activeKeyHash = rec.pendingKeyHash;
        rec.activePk = rec.pendingPk;
        rec.pendingHeader = 0;
        rec.pendingKeyHash = bytes32(0);
        delete rec.pendingPk;
    }

    /// Anyone may record the activation of a pending candidate key (retires the old active key).
    function finalizeCandidateRotation(address candidate) external {
        _activatePending(candidates[candidate]);
    }

    /// Effective candidate key hash now: the pending key once its activation epoch arrived,
    /// otherwise the active key (read-only view of [`_activatePending`]).
    function _effectiveCandidateKey(CandidateRecord storage rec) private view returns (bytes32) {
        if (rec.pendingKeyHash != bytes32(0) && uint64(rec.pendingHeader >> 16) <= currentEpoch()) {
            return rec.pendingKeyHash;
        }
        return rec.activeKeyHash;
    }

    /// PQ-only candidate key rotation staging pending -> active at targetEpoch() (zero ECDSA).
    /// Authorised either by the cold owner PQ key or by the current effective candidate PQ key
    /// (candidate self-rotation); both use XDC-PQ-V05-ROT-CAND over the candidate nonce.
    function rotateCandidatePQ(RotateCandidateArgs calldata a) external {
        CandidateRecord storage rec = candidates[a.candidate];
        if (rec.activeKeyHash == bytes32(0)) revert NotRegistered();
        if (((rec.activeHeader >> 80) & 1) != 0) revert CandidateRetired();
        _activatePending(rec);

        bytes32 authKh = keccak256(abi.encode(a.ownerSchemeId, a.ownerPk));
        bool selfRotation = authKh == _effectiveCandidateKey(rec);
        if (!selfRotation) {
            _checkOwnerKey(_coldOwner(a.candidate), a.ownerSchemeId, a.ownerPk);
        } else if (a.ownerSchemeId == 0 || a.ownerPk.length == 0) {
            revert BadKey();
        }

        bytes32 newKh = _checkKey(a.newSchemeId, a.newPk);
        if (newKh == rec.activeKeyHash || newKh == rec.pendingKeyHash) revert SameKey();
        _checkPopLeaf(a.newSchemeId, a.newPopSig);

        // A candidate self-rotation reads the candidate nonce but does not bump it, so the holder
        // of a stolen candidate key cannot stale a cold owner's revokeCandidatePQ or
        // owner-authorised rotateCandidatePQ signed at that nonce. The digest binds
        // the new key, and a replay of the same self-rotation hits SameKey.
        uint64 nonce = selfRotation ? nonces[a.candidate] : nonces[a.candidate]++;
        bytes memory payload = abi.encode(a.newSchemeId, newKh);
        _verifyPq(
            a.ownerSchemeId,
            a.ownerPk,
            _digest("XDC-PQ-V05-ROT-CAND", a.candidate, nonce, payload),
            a.ownerPqSig
        );
        _verifyPq(
            a.newSchemeId,
            a.newPk,
            _digest("XDC-PQ-V05-POP-CAND", a.candidate, nonce, payload),
            a.newPopSig
        );

        if (rec.pendingKeyHash != bytes32(0)) {
            retiredKeys[rec.pendingKeyHash] = true;
        }
        uint64 act = targetEpoch();
        rec.pendingHeader = uint256(a.newSchemeId) | (uint256(act) << 16);
        rec.pendingKeyHash = newKh;
        rec.pendingPk = a.newPk;
    }

    /// PQ-only candidate revocation by cold owner; retires active & pending keys (zero ECDSA).
    function revokeCandidatePQ(
        address candidate,
        uint16 ownerSchemeId,
        bytes calldata ownerPk,
        bytes calldata ownerPqSig
    ) external {
        CandidateRecord storage rec = candidates[candidate];
        if (rec.activeKeyHash == bytes32(0)) revert NotRegistered();
        if (((rec.activeHeader >> 80) & 1) != 0) revert CandidateRetired();
        _activatePending(rec);
        _checkOwnerKey(_coldOwner(candidate), ownerSchemeId, ownerPk);

        uint64 nonce = nonces[candidate]++;
        bytes32 d = _digest("XDC-PQ-V05-REVOKE-CAND", candidate, nonce, abi.encode(rec.activeKeyHash));
        _verifyPq(ownerSchemeId, ownerPk, d, ownerPqSig);

        rec.activeHeader |= (uint256(1) << 80);
        retiredKeys[rec.activeKeyHash] = true;
        if (rec.pendingKeyHash != bytes32(0)) {
            retiredKeys[rec.pendingKeyHash] = true;
            rec.pendingHeader = 0;
            rec.pendingKeyHash = bytes32(0);
            delete rec.pendingPk;
        }
    }

    struct OnboardNewcomerArgs {
        address owner;
        address candidate;
        uint16 ownerSchemeId;
        bytes ownerPk;
        bytes ownerPopSig;
        uint16 candSchemeId;
        bytes candPk;
        bytes candPopSig;
    }

    event ExitPath2Requested(
        address indexed legacyOwner,
        address indexed candidate,
        uint8 action,
        address sweepTo,
        uint64 withdrawBlock,
        uint64 withdrawIndex,
        uint64 nonce
    );

    error NotFrozenYet();
    error VaultExists();
    error BadAction();
    error DeployFailed();
    error LegacyCandidate();
    error LegacyOwner();
    error NotLegacyOwner();

    /// Stage 3 newcomer onboarding without any ECDSA key (at/after freezeBlock only). Anyone may
    /// relay. Only for candidates unknown to 0x88 and owners that never proposed on 0x88.
    /// Writes the newcomer cold owner PQ hash (slot 1, write-once), the candidate key
    /// (slot 3), and deploys the newcomer PQOwnerVault via CREATE2 (slot 5).
    /// Domain tag XDC-PQ-V05-ONBOARD-NEWCOMER; subject = candidate; nonce = slot 4 candidate nonce;
    /// opPayload = abi.encode(owner, ownerSchemeId, ownerKh, candSchemeId, candKh).
    function onboardPQNewcomer(OnboardNewcomerArgs calldata a) external returns (address vault) {
        if (!frozen()) revert NotFrozenYet();
        if (a.owner == address(0) || a.candidate == address(0)) revert BadKey();
        // Refuse contracts and registry-created vaults as the named owner.
        if (a.owner.code.length != 0 || isVault[a.owner]) revert LegacyOwner();
        if (vaults[a.candidate] != address(0)) revert VaultExists();
        // The candidate must be new to 0x88: a legacy 0x88 candidate keeps its 0x88 owner.
        if (_legacyCandidateOwner(a.candidate) != address(0)) revert LegacyCandidate();
        // Refuse a pre-freeze legacy cold owner as a newcomer candidate.
        // Do not reject on ownerPqHash[a.candidate]: any stranger can write ownerPqHash[x] via
        // onboardPQNewcomer(owner=x), which would burn x as a newcomer candidate;
        // owner operations use slot 12 ownerNonces so they cannot stale candidate nonces.
        if (legacyOwnerBound[a.candidate]) {
            revert LegacyOwner();
        }
        // The named owner must have no 0x88 candidate record, so a stranger cannot name an
        // unregistered legacy 0x88 owner and take over its slot 1 key. 0x88 keeps
        // ownerToCandidate entries after resign, so former owners stay excluded.
        if (_hasLegacyCandidates(a.owner)) revert LegacyOwner();
        // Refuse an already-registered voter address as an onboard owner so a stranger cannot
        // plant a slot 1 owner key onto an existing voter.
        if (voterPqHash[a.owner] != bytes32(0)) revert AlreadyRegistered();
        // The named owner must not be a legacy 0x88 candidate or an existing PQ candidate.
        if (_legacyCandidateOwner(a.owner) != address(0) || vaults[a.owner] != address(0)) {
            revert LegacyCandidate();
        }
        CandidateRecord storage ownerCand = candidates[a.owner];
        if (ownerCand.activeKeyHash != bytes32(0) || ((ownerCand.activeHeader >> 80) & 1) != 0) {
            revert LegacyCandidate();
        }
        CandidateRecord storage rec = candidates[a.candidate];
        if (rec.activeKeyHash != bytes32(0) || ((rec.activeHeader >> 80) & 1) != 0) {
            revert AlreadyRegistered();
        }
        bytes32 ownerKh = _checkKey(a.ownerSchemeId, a.ownerPk);
        bytes32 stored = ownerPqHash[a.owner];
        if (stored != bytes32(0) && stored != ownerKh) revert OwnerKeyMismatch();
        bytes32 candKh = _checkKey(a.candSchemeId, a.candPk);
        _checkPopLeaf(a.candSchemeId, a.candPopSig);

        uint64 nonce = nonces[a.candidate]++;
        bytes32 d = _digest(
            "XDC-PQ-V05-ONBOARD-NEWCOMER",
            a.candidate,
            nonce,
            abi.encode(a.owner, a.ownerSchemeId, ownerKh, a.candSchemeId, candKh)
        );
        _verifyPq(a.ownerSchemeId, a.ownerPk, d, a.ownerPopSig);
        _verifyPq(a.candSchemeId, a.candPk, d, a.candPopSig);

        ownerPqHash[a.owner] = ownerKh;
        rec.activeHeader = uint256(a.candSchemeId) | (uint256(targetEpoch()) << 16);
        rec.activeKeyHash = candKh;
        rec.activePk = a.candPk;

        bytes32 salt = keccak256(abi.encode(ownerKh, a.candidate, nonce));
        vault = address(new PQOwnerVault{salt: salt}(a.owner, a.candidate));
        if (vault == address(0)) revert DeployFailed();
        vaults[a.candidate] = vault;
        isVault[vault] = true;
        // A stranger can name the CREATE2-predicted vault address as an onboard owner before the
        // vault exists. Drop any slot 1 key written for that address, so a vault never carries an
        // owner key of its own.
        if (ownerPqHash[vault] != bytes32(0)) {
            delete ownerPqHash[vault];
        }
    }

    /// Exit Path 2 request for a legacy 0x88 owner (at/after freezeBlock only). Anyone may relay.
    /// action 0 = resign(candidate), 1 = withdraw(withdrawBlock, withdrawIndex).
    /// Domain tag XDC-PQ-V05-EXIT-PATH2; subject = legacyOwner; nonce = slot 9 exitBridgeNonce;
    /// opPayload = abi.encode(candidate, action, sweepTo, withdrawBlock, withdrawIndex).
    /// Verifies against slot 1 ownerPqHash, increments slot 9, and records the intent as an event
    /// for the deterministic post-transaction system call. 0x88 is never called or modified here.
    function requestExitPath2(
        address legacyOwner,
        address candidate,
        uint8 action,
        address sweepTo,
        uint64 withdrawBlock,
        uint64 withdrawIndex,
        uint16 ownerSchemeId,
        bytes calldata ownerPk,
        bytes calldata ownerPqSig
    ) external {
        if (!frozen()) revert NotFrozenYet();
        if (action > 1) revert BadAction();
        if (sweepTo == address(0)) revert BadKey();
        // Only an owner that authenticated via pre-freeze registerOwnerPQ may drive Exit Path 2.
        if (!legacyOwnerBound[legacyOwner]) revert NotLegacyOwner();
        _checkOwnerKey(legacyOwner, ownerSchemeId, ownerPk);
        // Action 0 (resign) acts on 0x88 as legacyOwner for `candidate`, so candidate must be a 0x88
        // candidate of legacyOwner. Action 1 (withdraw) runs 0x88.withdraw(blockNumber, index) as
        // legacyOwner, which reads only withdrawsState[legacyOwner]; anyone can re-propose a resigned
        // candidate and overwrite its 0x88 owner, so withdraw is not gated on candidate ownership.
        // The pre-freeze owner binding above still applies.
        if (action == 0 && _legacyCandidateOwner(candidate) != legacyOwner) {
            revert UnknownCandidate();
        }
        uint64 nonce = exitBridgeNonces[legacyOwner]++;
        bytes32 d = _digest(
            "XDC-PQ-V05-EXIT-PATH2",
            legacyOwner,
            nonce,
            abi.encode(candidate, action, sweepTo, withdrawBlock, withdrawIndex)
        );
        _verifyPq(ownerSchemeId, ownerPk, d, ownerPqSig);
        emit ExitPath2Requested(
            legacyOwner, candidate, action, sweepTo, withdrawBlock, withdrawIndex, nonce
        );
    }


    function _notFrozen() private view {
        if (frozen()) revert EcdsaFrozen();
    }

    function _checkKey(uint16 schemeId, bytes calldata pk) private view returns (bytes32 kh) {
        if (schemeId == 0) revert BadScheme();
        if (pk.length == 0) revert BadKey();
        kh = keccak256(abi.encode(schemeId, pk));
        if (retiredKeys[kh]) revert KeyRetired();
    }

    function _checkPopLeaf(uint16 schemeId, bytes calldata popSig) private pure {
        if (schemeId == SCHEME_XMSS || schemeId == SCHEME_XMSS_160) {
            if (popSig.length < 4 || uint32(bytes4(popSig[:4])) != 0) revert BadPopLeaf();
        }
    }

    function _checkOwnerKey(address owner, uint16 ownerSchemeId, bytes calldata ownerPk) private view {
        bytes32 storedOwner = ownerPqHash[owner];
        if (storedOwner == bytes32(0)) revert OwnerNotRegistered();
        if (keccak256(abi.encode(ownerSchemeId, ownerPk)) != storedOwner) revert OwnerKeyMismatch();
    }

    /// Read-only lookup of candidate owner on untouched XDCValidator (0x88).
    function _candidateOwner(address candidate) private view returns (address owner) {
        (bool ok, bytes memory out) =
            VALIDATOR_0X88.staticcall(abi.encodeWithSignature("getCandidateOwner(address)", candidate));
        if (!ok || out.length != 32) revert UnknownCandidate();
        owner = abi.decode(out, (address));
        if (owner == address(0)) revert UnknownCandidate();
    }

    /// Owner whose PQ key authorises the cold-owner path for `candidate`. A Stage-3 newcomer
    /// proposes through its PQOwnerVault, so its 0x88 owner is the vault, and ownerPqHash[vault]
    /// is never set. When the 0x88 owner is a registry-deployed vault, resolve it to the vault's
    /// cold owner.
    function _coldOwner(address candidate) private view returns (address o) {
        o = _candidateOwner(candidate);
        if (isVault[o]) {
            (bool ok, bytes memory out) = o.staticcall(abi.encodeWithSignature("owner()"));
            if (!ok || out.length != 32) revert UnknownCandidate();
            o = abi.decode(out, (address));
        }
    }

    /// Read-only 0x88 owner of `candidate`; address(0) when the candidate is unknown to 0x88
    /// or 0x88 does not answer with one address word.
    function _legacyCandidateOwner(address candidate) private view returns (address owner) {
        (bool ok, bytes memory out) =
            VALIDATOR_0X88.staticcall(abi.encodeWithSignature("getCandidateOwner(address)", candidate));
        if (ok && out.length == 32) owner = abi.decode(out, (address));
    }

    /// True when 0x88 lists at least one candidate ever proposed by `owner`
    /// (`ownerToCandidate(owner, 0)` exists and is non-zero; the getter reverts when empty).
    function _hasLegacyCandidates(address owner) private view returns (bool) {
        // Gas-capped: the Solidity 0.4.x XDCValidator executes INVALID (0xfe) on an out-of-bounds
        // array index, which is the empty-list answer for ownerToCandidate(owner, 0). INVALID
        // consumes all gas forwarded to 0x88 and refunds nothing, unlike REVERT (0xfd), so an
        // uncapped call would leave too little gas for the PQ_VERIFY calls and the vault CREATE2.
        (bool ok, bytes memory out) = VALIDATOR_0X88.staticcall{gas: LEGACY_0X88_LOOKUP_GAS}(
            abi.encodeWithSignature("ownerToCandidate(address,uint256)", owner, uint256(0))
        );
        return ok && out.length == 32 && abi.decode(out, (address)) != address(0);
    }

    function _digest(string memory tag, address subject, uint64 nonce, bytes memory payload)
        private
        view
        returns (bytes32)
    {
        return keccak256(
            abi.encodePacked(
                uint8(bytes(tag).length),
                tag,
                uint64(block.chainid),
                address(this),
                abi.encode(subject, nonce, payload)
            )
        );
    }

    function _verifyPq(uint16 schemeId, bytes calldata pk, bytes32 digest, bytes calldata sig) private view {
        bytes memory input = abi.encode(uint256(schemeId), pk, abi.encodePacked(digest), sig);
        (bool ok, bytes memory out) = PQ_VERIFY.staticcall(input);
        if (!ok || out.length != 32 || uint256(bytes32(out)) != 1) revert BadPqProof();
    }
}
