// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

import {Receiver} from "solady/accounts/Receiver.sol";
import {LibCall} from "solady/utils/LibCall.sol";

import {Keystore} from "../Keystore.sol";
import {IPolicy} from "../interfaces/IPolicy.sol";
import {ActorId} from "../libraries/ActorId.sol";
import {Scopes} from "../libraries/Scopes.sol";

/// @notice A single call in an execution batch.
struct Call {
    /// @dev Address the account calls.
    address target;
    /// @dev Wei forwarded with the call.
    uint256 value;
    /// @dev Calldata passed to `target`.
    bytes data;
}

/// @notice Suggested stateless reference smart-account implementation for EIP-8130.
///         NOT required by EIP-8130 — accounts may run any bytecode.
///
///         Provides:
///           - Batched execution ({execute}, {executeBatch}) for `address(this)` and live operational k1 actors
///           - ERC-1271 ({isValidSignature}) backed by {Keystore.validateSignature} and {Scopes.isOperator}
///           - Zero-storage policy execution ({executeByPolicy}) backed by 1-slot {Keystore.POLICY_AUTHENTICATOR}
///             records (`Scopes.POLICY`): authorization, protocol-prunable expiry, surgical revocation (`delete`),
///             and slot-overwriting renewals all live in {Keystore} via `applySignedAccountChanges` / `0x03`, keeping
///             this account completely stateless and execution calldata free of signatures
///
/// @author Coinbase
contract DefaultAccount is Receiver {
    /// @notice A policy grant whose hash is registered as `actorId` in {Keystore} under {Keystore.POLICY_AUTHENTICATOR}
    ///         with {Scopes.POLICY}. Expiry lives natively in `Keystore.ActorConfig.expiry` so expired grants are
    ///         protocol-prunable and renewals overwrite the exact same slot in both {Keystore} and stateful policies.
    struct PolicyGrant {
        address caller; // Required msg.sender, or address(0) for an open grant
        address policy; // IPolicy implementation
        uint48 validAfter; // Inclusive Unix seconds; 0 = no lower bound
        bytes32 salt; // Isolates distinct grants/budgets; kept constant across renewals to overwrite slots
        bytes policyData; // Policy-specific configuration preimage
    }

    /// @notice The Keystore system contract holding this account's actors and policy records.
    Keystore public immutable KEYSTORE;

    /// @notice ERC-1271 magic value: bytes4(keccak256("isValidSignature(bytes32,bytes)")).
    bytes4 internal constant ERC1271_MAGIC_VALUE = 0x1626ba7e;

    /// @notice ERC-1271 failure sentinel.
    bytes4 internal constant ERC1271_INVALID = 0xffffffff;

    /// @notice Typehash for {PolicyGrant} -> `actorId`; first byte 0xbf (RLP string prefix).
    bytes32 public constant POLICY_ACTOR_TYPEHASH =
        keccak256("PolicyActorBinding(address caller,address policy,uint48 validAfter,bytes32 salt,bytes policyData)");

    /// @notice The caller lacks the required operational authority.
    error UnauthorizedCaller();

    /// @notice The policy address in a grant was `address(0)`.
    error InvalidPolicy();

    /// @notice The policy grant is not a live (`POLICY_AUTHENTICATOR`, `Scopes.POLICY`) actor in {Keystore}
    ///         (never authorized, revoked, or expired).
    error PolicyGrantNotAuthorized(bytes32 actorId);

    /// @notice `msg.sender` does not match the grant's bound `caller`.
    error UnauthorizedPolicyCaller(address caller);

    /// @notice `block.timestamp < grant.validAfter`.
    error PolicyGrantNotActive();

    /// @notice A policy returned a call targeting `address(this)` or `KEYSTORE`.
    error PolicyCallTargetNotAllowed(address target);

    /// @notice {executeByPolicy} was re-entered while a policy execution was already active.
    error PolicyReentrancy();

    /// @notice Emitted when a Keystore-authorized policy grant executes.
    event PolicyExecuted(bytes32 indexed actorId, address indexed policy, address indexed caller);

    /// @dev Transient reentrancy flag set for the duration of {executeByPolicy}.
    bool internal transient _policyExecuting;

    constructor(address keystore) {
        KEYSTORE = Keystore(keystore);
    }

    // ══════════════════════════════════════════════
    //  EXECUTION
    // ══════════════════════════════════════════════

    /// @notice Executes a batch of calls from the account; reverts the entire batch if any call fails.
    function executeBatch(Call[] calldata calls) external virtual {
        if (!_isAuthorizedCaller(msg.sender)) revert UnauthorizedCaller();
        for (uint256 i; i < calls.length; i++) {
            (bool success, bytes memory result) = calls[i].target.call{value: calls[i].value}(calls[i].data);
            if (!success) LibCall.bubbleUpRevert(result);
        }
    }

    /// @notice Executes a single call from the account.
    function execute(address target, uint256 value, bytes calldata data) external virtual {
        if (!_isAuthorizedCaller(msg.sender)) revert UnauthorizedCaller();
        (bool success, bytes memory result) = target.call{value: value}(data);
        if (!success) LibCall.bubbleUpRevert(result);
    }

    // ══════════════════════════════════════════════
    //  KEYSTORE-BACKED STATELESS POLICY EXECUTION
    // ══════════════════════════════════════════════

    /// @notice Computes the 32-byte Keystore `actorId` for `grant`.
    function computePolicyActorId(PolicyGrant calldata grant) public pure returns (bytes32) {
        return keccak256(
            abi.encode(
                POLICY_ACTOR_TYPEHASH,
                grant.caller,
                grant.policy,
                grant.validAfter,
                grant.salt,
                keccak256(grant.policyData)
            )
        );
    }

    /// @notice Executes `grant` if it is a live ({Keystore.POLICY_AUTHENTICATOR}, {Scopes.POLICY}) actor in {Keystore}.
    ///         On first use, the caller (session key, sub-account, or subscription service) supplies the account's
    ///         signed `0x03` config change in `account_changes` before `calls` run; subsequent uses carry no `0x03`.
    function executeByPolicy(PolicyGrant calldata grant, bytes calldata callData)
        external
        virtual
        returns (bytes[] memory results)
    {
        if (_policyExecuting) revert PolicyReentrancy();
        _policyExecuting = true;

        if (grant.policy == address(0)) revert InvalidPolicy();
        if (grant.caller != address(0) && msg.sender != grant.caller) {
            revert UnauthorizedPolicyCaller(msg.sender);
        }
        if (grant.validAfter != 0 && block.timestamp < grant.validAfter) revert PolicyGrantNotActive();

        bytes32 actorId = computePolicyActorId(grant);
        Keystore.ActorConfig memory config = KEYSTORE.getActorConfig(address(this), actorId);
        if (config.authenticator != KEYSTORE.POLICY_AUTHENTICATOR() || !Scopes.isPolicy(config.scope)) {
            revert PolicyGrantNotAuthorized(actorId);
        }

        (Call[] memory calls, bytes memory postData) =
            IPolicy(grant.policy).onExecute(actorId, grant.caller, grant.policyData, callData);

        results = new bytes[](calls.length);
        for (uint256 i; i < calls.length; i++) {
            address target = calls[i].target;
            if (target == address(this) || target == address(KEYSTORE)) revert PolicyCallTargetNotAllowed(target);
            (bool success, bytes memory result) = target.call{value: calls[i].value}(calls[i].data);
            if (!success) LibCall.bubbleUpRevert(result);
            results[i] = result;
        }
        if (postData.length != 0) IPolicy(grant.policy).onPostExecute(actorId, postData);

        _policyExecuting = false;
        emit PolicyExecuted(actorId, grant.policy, msg.sender);
    }

    // ══════════════════════════════════════════════
    //  ERC-1271
    // ══════════════════════════════════════════════

    /// @notice Validates an ERC-1271 signature via {Keystore.validateSignature}, requiring {Scopes.isOperator}.
    ///         Never reverts.
    function isValidSignature(bytes32 hash, bytes calldata signature) external view virtual returns (bytes4) {
        try KEYSTORE.validateSignature(address(this), hash, signature) returns (bytes32, uint8 scope) {
            return Scopes.isOperator(scope) ? ERC1271_MAGIC_VALUE : ERC1271_INVALID;
        } catch {
            return ERC1271_INVALID;
        }
    }

    // ══════════════════════════════════════════════
    //  VIEWS
    // ══════════════════════════════════════════════

    /// @notice Returns whether `caller` may drive {execute} / {executeBatch} on this account.
    function isAuthorizedCaller(address caller) external view returns (bool) {
        return _isAuthorizedCaller(caller);
    }

    /// @notice Returns whether `grant` is currently a live, unexpired policy actor on this account in {Keystore}.
    function isPolicyAuthorized(PolicyGrant calldata grant) external view returns (bool) {
        if (grant.policy == address(0)) return false;
        Keystore.ActorConfig memory config = KEYSTORE.getActorConfig(address(this), computePolicyActorId(grant));
        return config.authenticator == KEYSTORE.POLICY_AUTHENTICATOR() && Scopes.isPolicy(config.scope);
    }

    // ══════════════════════════════════════════════
    //  INTERNALS
    // ══════════════════════════════════════════════

    function _isAuthorizedCaller(address caller) internal view virtual returns (bool) {
        if (caller == address(this)) return true;
        Keystore.ActorConfig memory config = KEYSTORE.getActorConfig(address(this), ActorId.fromAddress(caller));
        if (config.authenticator != KEYSTORE.K1_AUTHENTICATOR()) return false;
        return Scopes.isOperator(config.scope);
    }
}
