// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity 0.8.28;

/// Devnet only: minimal non-proxy Stage-3 PQOwnerVault for post-freeze newcomers
/// (XDPoS PQ Consensus v0.5; spec/consensus/pq-v05-params.md Section 5.1, U6).
/// Deployed by PQRegistry.onboardPQNewcomer via CREATE2. Holds no owner key itself: every
/// sweep reads the CURRENT ownerPqHash[owner] from PQRegistry (0x0000..009b), so
/// rotateOwnerPQ updates vault authority automatically. All authority is a PQ signature
/// verified through STATICCALL 0x0101 PQ_VERIFY; there is no ECDSA path.
///
/// Statement: keccak256(abi.encodePacked(uint8(len(tag)), tag, uint64(chainid), address(this),
///            abi.encode(vaultNonce, opArgs, sweepTo))) with tag XDC-PQ-V05-VAULT-<OP>, binding the
///            chain id, this vault, the monotonic vault nonce, the operation arguments and the
///            sweep destination. vaultSweepPQ keeps its original statement with
///            abi.encode(vaultNonce, sweepTo).
///
/// Operations (Section 5.1): vaultSweepPQ, vaultResignPQ, vaultWithdrawAndSweepPQ,
/// vaultVotePQ, vaultUnvotePQ, vaultUploadKYCPQ, and the payable vaultProposePQ. The 0x88 operations are forwarded to the
/// untouched XDCValidator at 0x88 with this vault as msg.sender.
/// Checks-effects-interactions: vaultNonce is incremented before the value transfer.
///
/// Side-channel note: all inputs and 0x0101 calls are public on-chain data; off-chain owner
/// signers must use constant-time ML-DSA implementations and keep cold keys offline.
contract PQOwnerVault {
    address private constant PQ_VERIFY = address(0x0101);

    address public immutable registry;
    address public immutable owner;
    address public immutable candidate;

    uint64 public vaultNonce; // slot 0

    error NotRegistry();
    error OwnerNotRegistered();
    error OwnerKeyMismatch();
    error BadPqProof();
    error BadSweepTo();
    error SweepFailed();
    error Reentered();
    error BadTarget();
    error CallFailed();
    error BadValue();

    address private constant VALIDATOR_0X88 = address(0x88);

    /// Minimum stake 0x88.propose(candidate) accepts, in wei (10,000,000 XDC).
    uint256 public constant MIN_PROPOSE_STAKE = 10_000_000 ether;

    uint256 private locked = 1;

    constructor(address owner_, address candidate_) {
        if (msg.sender != address(0x9b)) revert NotRegistry();
        registry = msg.sender;
        owner = owner_;
        candidate = candidate_;
    }

    receive() external payable {}

    /// Sweep the vault balance to the signed sweepTo. Anyone may relay.
    function vaultSweepPQ(uint16 ownerSchemeId, bytes calldata ownerPk, address sweepTo, bytes calldata ownerPqSig)
        external
    {
        if (locked != 1) revert Reentered();
        locked = 2;
        if (sweepTo == address(0)) revert BadSweepTo();
        (bool ok, bytes memory out) =
            registry.staticcall(abi.encodeWithSignature("ownerPqHash(address)", owner));
        if (!ok || out.length != 32) revert OwnerNotRegistered();
        bytes32 stored = abi.decode(out, (bytes32));
        if (stored == bytes32(0)) revert OwnerNotRegistered();
        if (keccak256(abi.encode(ownerSchemeId, ownerPk)) != stored) revert OwnerKeyMismatch();

        uint64 nonce = vaultNonce;
        bytes32 digest = keccak256(
            abi.encodePacked(
                uint8(bytes("XDC-PQ-V05-VAULT-SWEEP").length),
                "XDC-PQ-V05-VAULT-SWEEP",
                uint64(block.chainid),
                address(this),
                abi.encode(nonce, sweepTo)
            )
        );
        bytes memory input = abi.encode(uint256(ownerSchemeId), ownerPk, abi.encodePacked(digest), ownerPqSig);
        (bool vok, bytes memory vout) = PQ_VERIFY.staticcall(input);
        if (!vok || vout.length != 32 || uint256(bytes32(vout)) != 1) revert BadPqProof();

        vaultNonce = vaultNonce + 1;
        (bool sent,) = sweepTo.call{value: address(this).balance}("");
        if (!sent) revert SweepFailed();
        locked = 1;
    }

    /// Shared authorisation: current owner key, PQ proof over the operation statement, then the
    /// nonce bump (before any external call).
    function _authorise(string memory tag, bytes memory opArgs, address sweepTo, uint16 ownerSchemeId, bytes calldata ownerPk, bytes calldata ownerPqSig)
        private
    {
        if (locked != 1) revert Reentered();
        locked = 2;
        (bool ok, bytes memory out) =
            registry.staticcall(abi.encodeWithSignature("ownerPqHash(address)", owner));
        if (!ok || out.length != 32) revert OwnerNotRegistered();
        bytes32 stored = abi.decode(out, (bytes32));
        if (stored == bytes32(0)) revert OwnerNotRegistered();
        if (keccak256(abi.encode(ownerSchemeId, ownerPk)) != stored) revert OwnerKeyMismatch();

        bytes32 digest = _opDigest(tag, opArgs, sweepTo);
        bytes memory input = abi.encode(uint256(ownerSchemeId), ownerPk, abi.encodePacked(digest), ownerPqSig);
        (bool vok, bytes memory vout) = PQ_VERIFY.staticcall(input);
        if (!vok || vout.length != 32 || uint256(bytes32(vout)) != 1) revert BadPqProof();
        vaultNonce = vaultNonce + 1;
    }

    function _opDigest(string memory tag, bytes memory opArgs, address sweepTo) private view returns (bytes32) {
        return keccak256(
            abi.encodePacked(
                uint8(bytes(tag).length),
                tag,
                uint64(block.chainid),
                address(this),
                abi.encode(vaultNonce, opArgs, sweepTo)
            )
        );
    }

    function _forward(bytes memory data) private {
        (bool ok,) = VALIDATOR_0X88.call(data);
        if (!ok) revert CallFailed();
    }

    function _sweep(address sweepTo) private {
        if (sweepTo == address(0)) revert BadSweepTo();
        (bool sent,) = sweepTo.call{value: address(this).balance}("");
        if (!sent) revert SweepFailed();
    }

    /// Resign the vault's candidate on 0x88. Anyone may relay.
    function vaultResignPQ(uint16 ownerSchemeId, bytes calldata ownerPk, address target, bytes calldata ownerPqSig)
        external
    {
        if (target != candidate) revert BadTarget();
        _authorise("XDC-PQ-V05-VAULT-RESIGN", abi.encode(target), address(0), ownerSchemeId, ownerPk, ownerPqSig);
        _forward(abi.encodeWithSignature("resign(address)", target));
        locked = 1;
    }

    /// Withdraw 0x88 stake of (withdrawBlock, withdrawIndex) into the vault and sweep it to sweepTo.
    function vaultWithdrawAndSweepPQ(
        uint16 ownerSchemeId,
        bytes calldata ownerPk,
        uint64 withdrawBlock,
        uint64 withdrawIndex,
        address sweepTo,
        bytes calldata ownerPqSig
    ) external {
        if (sweepTo == address(0)) revert BadSweepTo();
        _authorise(
            "XDC-PQ-V05-VAULT-WITHDRAW",
            abi.encode(withdrawBlock, withdrawIndex),
            sweepTo,
            ownerSchemeId,
            ownerPk,
            ownerPqSig
        );
        _forward(abi.encodeWithSignature("withdraw(uint256,uint256)", uint256(withdrawBlock), uint256(withdrawIndex)));
        _sweep(sweepTo);
        locked = 1;
    }

    /// Vote for `target` on 0x88 with the value sent along. Anyone may relay.
    function vaultVotePQ(uint16 ownerSchemeId, bytes calldata ownerPk, address target, bytes calldata ownerPqSig)
        external
        payable
    {
        if (target == address(0)) revert BadTarget();
        _authorise("XDC-PQ-V05-VAULT-VOTE", abi.encode(target), address(0), ownerSchemeId, ownerPk, ownerPqSig);
        (bool ok,) = VALIDATOR_0X88.call{value: msg.value}(abi.encodeWithSignature("vote(address)", target));
        if (!ok) revert CallFailed();
        locked = 1;
    }

    /// Unvote up to `cap` of the vault's vote for `target` on 0x88 (`unvote(address,uint256)`).
    /// `cap` is part of the signed operation arguments. Anyone may relay.
    function vaultUnvotePQ(
        uint16 ownerSchemeId,
        bytes calldata ownerPk,
        address target,
        uint256 cap,
        bytes calldata ownerPqSig
    ) external {
        if (target == address(0)) revert BadTarget();
        _authorise(
            "XDC-PQ-V05-VAULT-UNVOTE",
            abi.encode(target, cap),
            address(0),
            ownerSchemeId,
            ownerPk,
            ownerPqSig
        );
        _forward(abi.encodeWithSignature("unvote(address,uint256)", target, cap));
        locked = 1;
    }

    /// Upload the KYC string of the vault's candidate on 0x88. Anyone may relay.
    function vaultUploadKYCPQ(uint16 ownerSchemeId, bytes calldata ownerPk, string calldata kyc, bytes calldata ownerPqSig)
        external
    {
        _authorise("XDC-PQ-V05-VAULT-UPLOADKYC", abi.encode(kyc), address(0), ownerSchemeId, ownerPk, ownerPqSig);
        _forward(abi.encodeWithSignature("uploadKYC(string)", kyc));
        locked = 1;
    }

    /// Propose the vault's candidate on 0x88 with the stake sent along (at least
    /// MIN_PROPOSE_STAKE). opArgs is abi.encode(target, msg.value), so a relayed signature
    /// cannot be submitted with a different stake. Anyone may relay. A failed 0x88.propose
    /// reverts the whole call, so the stake is never kept by the vault.
    function vaultProposePQ(uint16 ownerSchemeId, bytes calldata ownerPk, address target, bytes calldata ownerPqSig)
        external
        payable
    {
        if (target != candidate) revert BadTarget();
        if (msg.value < MIN_PROPOSE_STAKE) revert BadValue();
        _authorise(
            "XDC-PQ-V05-VAULT-PROPOSE",
            abi.encode(target, msg.value),
            address(0),
            ownerSchemeId,
            ownerPk,
            ownerPqSig
        );
        (bool ok,) = VALIDATOR_0X88.call{value: msg.value}(abi.encodeWithSignature("propose(address)", target));
        if (!ok) revert CallFailed();
        locked = 1;
    }
}
