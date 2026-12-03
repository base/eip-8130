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
///         NOT required by EIP-8130 — accounts may run any bytecode and manage their own storage.
///
///         Provides:
///           - Batched execution ({execute}, {executeBatch}) for `address(this)` and live operational k1 actors
///           - ERC-1271 ({isValidSignature}) backed by {Keystore.validateSignature} and {Scopes.isOperator}
///           - Account-storage JIT policy grants ({authorizePolicy}, {revokePolicy}, {executeByPolicy}), keeping
///             policy state completely in account storage (ERC-7201 namespaced) and outside {Keystore}
///
/// @author Coinbase
contract DefaultAccount is Receiver {
    /// @notice An account-owned policy grant authorizing a caller (or any caller if `address(0)`) to invoke `policy`.
    struct PolicyGrant {
        address caller; // Required msg.sender, or address(0) for an open grant
        address policy; // IPolicy implementation
        uint48 validAfter; // Inclusive Unix seconds; 0 = no lower bound
        uint48 validBefore; // Inclusive Unix seconds; 0 = no upper bound
        bytes32 salt; // Unique salt for surgical per-grant revocation and isolated budgets
        bytes policyData; // Policy-specific configuration preimage
    }

    /// @custom:storage-location erc7201:eip8130.reference.DefaultAccount.storage
    struct PolicyStorage {
        mapping(bytes32 grantId => bool) authorizedGrants;
        mapping(bytes32 grantId => bool) revokedGrants;
    }

    /// @notice The Keystore system contract holding this account's core actors.
    Keystore public immutable KEYSTORE;

    /// @notice ERC-1271 magic value: bytes4(keccak256("isValidSignature(bytes32,bytes)")).
    bytes4 internal constant ERC1271_MAGIC_VALUE = 0x1626ba7e;

    /// @notice ERC-1271 failure sentinel.
    bytes4 internal constant ERC1271_INVALID = 0xffffffff;

    /// @notice Typehash for {PolicyGrant}; first byte 0xbd (RLP string prefix).
    bytes32 public constant POLICY_GRANT_TYPEHASH = keccak256(
        "PolicyGrant(address account,address caller,address policy,uint48 validAfter,uint48 validBefore,bytes32 salt,bytes policyData)"
    );

    /// @dev ERC-7201 slot: keccak256(abi.encode(uint256(keccak256("eip8130.reference.DefaultAccount.storage")) - 1)) & ~bytes32(uint256(0xff))
    bytes32 private constant POLICY_STORAGE_SLOT = 0x05a0379855e452fe826f5c2aa2d51848a5fe3d4688c8e29882b0b02a8b041d00;

    /// @notice The caller lacks the required authority.
    error UnauthorizedCaller();

    /// @notice The policy address in a grant was `address(0)`.
    error InvalidPolicy();

    /// @notice The policy grant has been permanently revoked.
    error PolicyGrantRevoked(bytes32 grantId);

    /// @notice The policy grant has not been authorized and no admin signature was supplied.
    error PolicyGrantNotAuthorized(bytes32 grantId);

    /// @notice `msg.sender` does not match the grant's bound `caller`.
    error UnauthorizedPolicyCaller(address caller);

    /// @notice `block.timestamp < grant.validAfter`.
    error PolicyGrantNotActive();

    /// @notice `block.timestamp > grant.validBefore`.
    error PolicyGrantExpired();

    /// @notice A policy returned a call targeting `address(this)` or `KEYSTORE`.
    error PolicyCallTargetNotAllowed(address target);

    /// @notice {executeByPolicy} was re-entered while a policy execution was already active.
    error PolicyReentrancy();

    /// @notice Emitted when a policy grant is authorized in account storage.
    event PolicyAuthorized(bytes32 indexed grantId, address indexed policy, address indexed caller);

    /// @notice Emitted when a policy grant is permanently revoked in account storage.
    event PolicyRevoked(bytes32 indexed grantId);

    /// @notice Emitted when a policy grant executes.
    event PolicyExecuted(bytes32 indexed grantId, address indexed policy, address indexed caller);

    /// @dev Set for the duration of {executeByPolicy}.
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
    //  ACCOUNT-OWNED POLICY GRANTS (JIT + SURGICAL REVOKE)
    // ══════════════════════════════════════════════

    /// @notice Computes the account-scoped identifier for `grant`.
    function computePolicyGrantId(PolicyGrant calldata grant) public view returns (bytes32) {
        return keccak256(
            abi.encode(
                POLICY_GRANT_TYPEHASH,
                address(this),
                grant.caller,
                grant.policy,
                grant.validAfter,
                grant.validBefore,
                grant.salt,
                keccak256(grant.policyData)
            )
        );
    }

    /// @notice Authorizes `grant` in this account's storage.
    ///         Either called directly by an admin caller (`address(this)` or live admin k1 actor) with empty
    ///         `adminSig`, or permissionlessly relayed with an {Scopes.ADMIN} signature validated via
    ///         {Keystore.validateSignature} over `computePolicyGrantId(grant)`.
    function authorizePolicy(PolicyGrant calldata grant, bytes calldata adminSig)
        external
        virtual
        returns (bytes32 grantId)
    {
        if (grant.policy == address(0)) revert InvalidPolicy();
        grantId = computePolicyGrantId(grant);

        PolicyStorage storage $ = _policyStorage();
        if ($.revokedGrants[grantId]) revert PolicyGrantRevoked(grantId);
        if ($.authorizedGrants[grantId]) return grantId;

        if (adminSig.length > 0) {
            _verifyAdminGrantSig(grantId, adminSig);
        } else if (!_isAdminCaller(msg.sender)) {
            revert UnauthorizedCaller();
        }

        $.authorizedGrants[grantId] = true;
        emit PolicyAuthorized(grantId, grant.policy, grant.caller);
    }

    /// @notice Permanently revokes `grantId` in this account's storage (whether already authorized or still unlanded).
    function revokePolicy(bytes32 grantId) external virtual {
        if (!_isAdminCaller(msg.sender)) revert UnauthorizedCaller();
        PolicyStorage storage $ = _policyStorage();
        $.revokedGrants[grantId] = true;
        $.authorizedGrants[grantId] = false;
        emit PolicyRevoked(grantId);
    }

    /// @notice Executes a policy grant. If the grant is not yet stored in this account, `adminSig` authorizes it
    ///         just-in-time (JIT) in the same call; subsequent uses omit `adminSig`.
    function executeByPolicy(PolicyGrant calldata grant, bytes calldata adminSig, bytes calldata callData)
        external
        virtual
        returns (bytes[] memory results)
    {
        if (_policyExecuting) revert PolicyReentrancy();
        _policyExecuting = true;

        if (grant.policy == address(0)) revert InvalidPolicy();
        bytes32 grantId = computePolicyGrantId(grant);

        PolicyStorage storage $ = _policyStorage();
        if ($.revokedGrants[grantId]) revert PolicyGrantRevoked(grantId);

        if (!$.authorizedGrants[grantId]) {
            if (adminSig.length == 0) revert PolicyGrantNotAuthorized(grantId);
            _verifyAdminGrantSig(grantId, adminSig);
            $.authorizedGrants[grantId] = true;
            emit PolicyAuthorized(grantId, grant.policy, grant.caller);
        }

        if (grant.caller != address(0) && msg.sender != grant.caller) {
            revert UnauthorizedPolicyCaller(msg.sender);
        }
        if (grant.validAfter != 0 && block.timestamp < grant.validAfter) revert PolicyGrantNotActive();
        if (grant.validBefore != 0 && block.timestamp > grant.validBefore) revert PolicyGrantExpired();

        (Call[] memory calls, bytes memory postData) =
            IPolicy(grant.policy).onExecute(grantId, grant.caller, grant.policyData, callData);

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

    /// @notice Returns whether `grantId` is currently authorized and unrevoked in account storage.
    function isPolicyAuthorized(bytes32 grantId) external view returns (bool) {
        PolicyStorage storage $ = _policyStorage();
        return $.authorizedGrants[grantId] && !$.revokedGrants[grantId];
    }

    /// @notice Returns whether `grantId` has been permanently revoked in account storage.
    function isPolicyRevoked(bytes32 grantId) external view returns (bool) {
        return _policyStorage().revokedGrants[grantId];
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

    function _isAdminCaller(address caller) internal view virtual returns (bool) {
        if (caller == address(this)) return true;
        Keystore.ActorConfig memory config = KEYSTORE.getActorConfig(address(this), ActorId.fromAddress(caller));
        if (config.authenticator != KEYSTORE.K1_AUTHENTICATOR()) return false;
        return Scopes.isAdmin(config.scope);
    }

    function _verifyAdminGrantSig(bytes32 grantId, bytes calldata adminSig) internal view {
        (, uint8 scope) = KEYSTORE.validateSignature(address(this), grantId, adminSig);
        if (!Scopes.isAdmin(scope)) revert UnauthorizedCaller();
    }

    function _policyStorage() private pure returns (PolicyStorage storage $) {
        assembly ("memory-safe") {
            $.slot := POLICY_STORAGE_SLOT
        }
    }
}
