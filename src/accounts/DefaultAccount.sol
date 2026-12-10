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

/// @notice Suggested reference smart-account implementation for EIP-8130.
///         NOT required by EIP-8130 — accounts may run any bytecode.
///
///         Provides:
///           - Batched execution ({execute}, {executeBatch}) for `address(this)` and live operational k1 actors
///           - ERC-1271 ({isValidSignature}) backed by {Keystore.validateSignature} and {Scopes.isOperator}
///           - Policy grants for external callers ({executeByPolicy}): a grant is a Keystore actor on this account
///             with `actorId = grantId` and `authenticator = policy` (installed, renewed, and revoked through
///             {Keystore.applySignedAccountChanges}), so its expiry is enforced and it is prunable like any other
///             actor. The bound caller executes it from its own transactions with no signatures in calldata
///
/// @author Coinbase
contract DefaultAccount is Receiver {
    /// @notice A policy grant. Together with its bound caller it hashes to `grantId` ({computeGrantId}); keeping
    ///         `salt` constant across renewals overwrites the same Keystore slot and stateful-policy slots.
    struct PolicyGrant {
        address policy; // IPolicy implementation; stored as the grant actor's authenticator
        bytes32 salt; // Isolates distinct grants/budgets; kept constant across renewals to overwrite slots
        bytes policyData; // Policy-specific configuration preimage
    }

    /// @notice The Keystore system contract holding this account's actors.
    Keystore public immutable KEYSTORE;

    /// @notice ERC-1271 magic value: bytes4(keccak256("isValidSignature(bytes32,bytes)")).
    bytes4 internal constant ERC1271_MAGIC_VALUE = 0x1626ba7e;

    /// @notice ERC-1271 failure sentinel.
    bytes4 internal constant ERC1271_INVALID = 0xffffffff;

    /// @notice Typehash for `(caller, PolicyGrant)` -> `grantId`.
    bytes32 public constant POLICY_GRANT_TYPEHASH =
        keccak256("PolicyGrant(address caller,address policy,bytes32 salt,bytes policyData)");

    /// @notice The caller lacks the required operational authority.
    error UnauthorizedCaller();

    /// @notice The policy address in a grant was `address(0)`.
    error InvalidPolicy();

    /// @notice `grantId` is not a live grant on this account (never installed, wrong caller, revoked, or expired).
    error PolicyGrantNotAuthorized(bytes32 grantId);

    /// @notice A policy returned a call targeting `address(this)` or `KEYSTORE`.
    error PolicyCallTargetNotAllowed(address target);

    /// @notice {executeByPolicy} was re-entered while a policy execution was already active.
    error PolicyReentrancy();

    /// @notice Emitted when a policy grant executes.
    event PolicyExecuted(bytes32 indexed grantId, address indexed policy, address indexed caller);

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
    //  POLICY GRANTS
    // ══════════════════════════════════════════════

    /// @notice Computes the `grantId` for `(caller, grant)`: the Keystore `actorId` of the grant on this account.
    function computeGrantId(address caller, PolicyGrant calldata grant) public pure returns (bytes32) {
        return
            keccak256(abi.encode(POLICY_GRANT_TYPEHASH, caller, grant.policy, grant.salt, keccak256(grant.policyData)));
    }

    /// @notice Builds the {Keystore.ActorUpdate} that installs (or renews) `grant` for `caller` until `expiry`
    ///         (`0` = none). The account's `CONFIG` actor signs it in a {Keystore.SignedAccountChanges} batch;
    ///         revoking is the same `actorId` with `authenticator = address(0)`.
    function grantActorUpdate(address caller, PolicyGrant calldata grant, uint48 expiry)
        external
        pure
        returns (Keystore.ActorUpdate memory)
    {
        return Keystore.ActorUpdate({
            actorId: computeGrantId(caller, grant), authenticator: grant.policy, expiry: expiry, scope: 0
        });
    }

    /// @notice Executes `grant` if `(msg.sender, grant)` is a live installed grant. `msg.sender` (session key,
    ///         sub-account, or subscription service) originates its own transaction; calldata carries no signatures.
    function executeByPolicy(PolicyGrant calldata grant, bytes calldata callData)
        external
        virtual
        returns (bytes[] memory results)
    {
        if (_policyExecuting) revert PolicyReentrancy();
        _policyExecuting = true;

        if (grant.policy == address(0)) revert InvalidPolicy();

        bytes32 grantId = computeGrantId(msg.sender, grant);
        if (!_isGrantLive(grantId, grant.policy)) revert PolicyGrantNotAuthorized(grantId);

        (Call[] memory calls, bytes memory postData) =
            IPolicy(grant.policy).onExecute(grantId, msg.sender, grant.policyData, callData);

        results = new bytes[](calls.length);
        for (uint256 i; i < calls.length; i++) {
            address target = calls[i].target;
            if (target == address(this) || target == address(KEYSTORE)) revert PolicyCallTargetNotAllowed(target);
            (bool success, bytes memory result) = target.call{value: calls[i].value}(calls[i].data);
            if (!success) LibCall.bubbleUpRevert(result);
            results[i] = result;
        }
        if (postData.length != 0) IPolicy(grant.policy).onPostExecute(grantId, postData);

        _policyExecuting = false;
        emit PolicyExecuted(grantId, grant.policy, msg.sender);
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

    /// @notice Returns whether `(caller, grant)` is currently a live, unexpired grant on this account.
    function isPolicyAuthorized(address caller, PolicyGrant calldata grant) external view returns (bool) {
        if (grant.policy == address(0)) return false;
        return _isGrantLive(computeGrantId(caller, grant), grant.policy);
    }

    // ══════════════════════════════════════════════
    //  INTERNALS
    // ══════════════════════════════════════════════

    /// @dev {Keystore.getActorConfig} returns all-zero for revoked or expired actors, so a live record is exactly
    ///      one whose authenticator is the grant's policy.
    function _isGrantLive(bytes32 grantId, address policy) internal view returns (bool) {
        return KEYSTORE.getActorConfig(address(this), grantId).authenticator == policy;
    }

    function _isAuthorizedCaller(address caller) internal view virtual returns (bool) {
        if (caller == address(this)) return true;
        Keystore.ActorConfig memory config = KEYSTORE.getActorConfig(address(this), ActorId.fromAddress(caller));
        if (config.authenticator != KEYSTORE.K1_AUTHENTICATOR()) return false;
        return Scopes.isOperator(config.scope);
    }
}
