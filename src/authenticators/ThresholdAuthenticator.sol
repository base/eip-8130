// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

import {IAuthenticator} from "../interfaces/IAuthenticator.sol";
import {ActorId} from "../libraries/ActorId.sol";

/// @notice Weighted M-of-N threshold multisig authenticator; actorId = computeConfigHash(config).
///
///         Subsumes weighted configurable-account multisigs (up to 48 weighted owners, threshold 1–255, up to 8
///         approvals per quorum, versioned atomic rotation) as a single EIP-8130 actor with zero state-trie changes.
///         Unlike single-curve multisigs, owners may mix any non-nested leaf authenticators (K1, P-256, WebAuthn,
///         or custom/post-quantum authenticators).
///
///         Data layout: abi.encode(Config config, Approval[] approvals)
///
/// @author Coinbase
contract ThresholdAuthenticator is IAuthenticator {
    /// @notice An owner entry in a threshold configuration.
    struct Owner {
        address authenticator; // K1_AUTHENTICATOR (address(1)) or non-nested IAuthenticator
        bytes32 actorId; // Owner's actorId under `authenticator`
        uint8 weight; // >= 1; sum of all owner weights <= 255
    }

    /// @notice Versioned weighted-owner configuration committed to by the returned `actorId`.
    struct Config {
        bytes32 salt;
        uint64 version;
        uint8 threshold; // 1..255; must be reachable by the 8 largest weights combined
        Owner[] owners; // 1..48 owners, strictly ascending by (authenticator, actorId)
    }

    /// @notice One owner's approval signature over {approvalDigest}.
    struct Approval {
        uint8 ownerIndex; // Index into `config.owners`, strictly ascending across `approvals`
        bytes signature; // Raw signature data for `config.owners[ownerIndex].authenticator`
    }

    /// @notice Maximum owners in a configuration.
    uint256 public constant MAX_OWNERS = 48;

    /// @notice Maximum approvals carried in one quorum verification.
    uint256 public constant MAX_APPROVALS = 8;

    /// @notice Native secp256k1 leaf authenticator sentinel (matches Keystore.K1_AUTHENTICATOR).
    address public constant K1_AUTHENTICATOR = address(1);

    /// @notice Non-signing policy sentinel authenticator (matches Keystore.POLICY_AUTHENTICATOR; disallowed as leaf).
    address public constant POLICY_AUTHENTICATOR = address(uint160(uint256(keccak256("eip8130.authenticator.policy"))));

    /// @notice Typehash for {Config}; first byte 0x8e (RLP string prefix).
    bytes32 public constant THRESHOLD_CONFIG_TYPEHASH = keccak256(
        "ThresholdConfig(bytes32 salt,uint64 version,uint8 threshold,ThresholdOwner[] owners)"
        "ThresholdOwner(address authenticator,bytes32 actorId,uint8 weight)"
    );

    /// @notice Typehash for each {Owner} leaf inside {Config}.
    bytes32 public constant THRESHOLD_OWNER_TYPEHASH =
        keccak256("ThresholdOwner(address authenticator,bytes32 actorId,uint8 weight)");

    /// @notice Domain separator for owner approvals; first byte 0xbb (RLP string prefix).
    bytes32 public constant THRESHOLD_APPROVAL_TYPEHASH =
        keccak256("ThresholdApproval(bytes32 hash,bytes32 configHash)");

    /// @notice Forbidden nested delegate authenticator address (prevents mutual recursion).
    address public immutable DELEGATE_AUTHENTICATOR;

    /// @dev secp256k1 half-order (n/2) for EIP-2 canonical low-s enforcement.
    uint256 internal constant SECP256K1_HALF_ORDER = 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0;

    error NoOwners();
    error TooManyOwners();
    error InvalidThreshold();
    error InvalidOwnerAuthenticator();
    error NestedAuthenticatorNotAllowed();
    error InvalidOwnerActorId();
    error InvalidWeight();
    error OwnersNotSortedOrDuplicate();
    error TotalWeightOverflow();
    error ThresholdUnreachable();
    error InvalidApprovalCount();
    error InvalidOwnerIndex();
    error ApprovalsNotSortedOrDuplicate();
    error RedundantApproval();

    /// @param delegateAuthenticator Address of DelegateAuthenticator to disallow as a leaf (may be address(0) in tests).
    constructor(address delegateAuthenticator) {
        DELEGATE_AUTHENTICATOR = delegateAuthenticator;
    }

    /// @notice Validates `config` and returns its 32-byte commitment (`actorId`).
    function computeConfigHash(Config memory config) public view returns (bytes32) {
        _validateConfig(config);

        bytes32[] memory ownerHashes = new bytes32[](config.owners.length);
        for (uint256 i; i < config.owners.length; i++) {
            Owner memory o = config.owners[i];
            ownerHashes[i] = keccak256(abi.encode(THRESHOLD_OWNER_TYPEHASH, o.authenticator, o.actorId, o.weight));
        }

        return keccak256(
            abi.encode(
                THRESHOLD_CONFIG_TYPEHASH,
                config.salt,
                config.version,
                config.threshold,
                keccak256(abi.encodePacked(ownerHashes))
            )
        );
    }

    /// @notice Computes the domain-separated digest each approving owner signs.
    function approvalDigest(bytes32 hash, bytes32 configHash) public pure returns (bytes32) {
        return keccak256(abi.encode(THRESHOLD_APPROVAL_TYPEHASH, hash, configHash));
    }

    /// @notice Verifies a minimal quorum of owner approvals over `hash` and returns `computeConfigHash(config)`,
    ///         or `bytes32(0)` if any approval fails verification or total weight is below `config.threshold`.
    function authenticate(bytes32 hash, bytes calldata data) external view returns (bytes32 actorId) {
        (Config memory config, Approval[] memory approvals) = abi.decode(data, (Config, Approval[]));

        uint256 approvalCount = approvals.length;
        if (approvalCount == 0 || approvalCount > MAX_APPROVALS) revert InvalidApprovalCount();

        bytes32 configHash = computeConfigHash(config);
        bytes32 digest = approvalDigest(hash, configHash);

        uint256 approvedWeight;
        uint256 minWeight = type(uint256).max;
        uint256 ownerCount = config.owners.length;
        uint256 prevIndex;

        for (uint256 i; i < approvalCount; i++) {
            uint8 idx = approvals[i].ownerIndex;
            if (idx >= ownerCount) revert InvalidOwnerIndex();
            if (i > 0 && idx <= prevIndex) revert ApprovalsNotSortedOrDuplicate();
            prevIndex = idx;

            Owner memory o = config.owners[idx];
            if (!_verifyLeaf(o, digest, approvals[i].signature)) return bytes32(0);

            approvedWeight += o.weight;
            if (o.weight < minWeight) minWeight = o.weight;
        }

        if (approvedWeight < config.threshold) return bytes32(0);
        // Minimal quorum: every included approval must be necessary to meet the threshold.
        if (approvedWeight - minWeight >= config.threshold) revert RedundantApproval();

        return configHash;
    }

    function _validateConfig(Config memory config) private view {
        uint256 len = config.owners.length;
        if (len == 0) revert NoOwners();
        if (len > MAX_OWNERS) revert TooManyOwners();
        if (config.threshold == 0) revert InvalidThreshold();

        uint256 totalWeight;
        uint8[8] memory top8;
        address prevAuth;
        bytes32 prevId;

        for (uint256 i; i < len; i++) {
            Owner memory o = config.owners[i];
            if (o.authenticator == address(0) || o.authenticator == POLICY_AUTHENTICATOR) {
                revert InvalidOwnerAuthenticator();
            }
            if (o.authenticator == address(this) || o.authenticator == DELEGATE_AUTHENTICATOR) {
                revert NestedAuthenticatorNotAllowed();
            }
            if (o.actorId == bytes32(0)) revert InvalidOwnerActorId();
            if (o.weight == 0) revert InvalidWeight();

            if (i > 0) {
                if (o.authenticator < prevAuth || (o.authenticator == prevAuth && o.actorId <= prevId)) {
                    revert OwnersNotSortedOrDuplicate();
                }
            }
            prevAuth = o.authenticator;
            prevId = o.actorId;

            totalWeight += o.weight;
            if (totalWeight > 255) revert TotalWeightOverflow();

            // Maintain the 8 largest weights to check reachability within MAX_APPROVALS.
            uint256 minSlot;
            for (uint256 j = 1; j < MAX_APPROVALS; j++) {
                if (top8[j] < top8[minSlot]) minSlot = j;
            }
            if (o.weight > top8[minSlot]) top8[minSlot] = o.weight;
        }

        uint256 maxReachable;
        for (uint256 j; j < MAX_APPROVALS; j++) {
            maxReachable += top8[j];
        }
        if (maxReachable < config.threshold) revert ThresholdUnreachable();
    }

    function _verifyLeaf(Owner memory o, bytes32 digest, bytes memory sig) private view returns (bool) {
        if (o.authenticator == K1_AUTHENTICATOR) {
            address recovered = _recoverK1(digest, sig);
            return recovered != address(0) && ActorId.fromAddress(recovered) == o.actorId;
        }
        return IAuthenticator(o.authenticator).authenticate(digest, sig) == o.actorId;
    }

    function _recoverK1(bytes32 digest, bytes memory sig) private pure returns (address) {
        if (sig.length != 65) return address(0);
        bytes32 r;
        bytes32 s;
        uint8 v;
        assembly ("memory-safe") {
            r := mload(add(sig, 0x20))
            s := mload(add(sig, 0x40))
            v := byte(0, mload(add(sig, 0x60)))
        }
        if (uint256(s) > SECP256K1_HALF_ORDER) return address(0);
        if (v != 27 && v != 28) return address(0);
        return ecrecover(digest, v, r, s);
    }
}
