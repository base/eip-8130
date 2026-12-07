// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

import {Keystore} from "../Keystore.sol";
import {Scopes} from "../libraries/Scopes.sol";

/// @notice Ephemeral CREATE2 initializer deployed by {KeystoreAccountFactory}.
///         Runs as the new account address (`code.length == 0`, `address(this) != tx.origin`), initializes the
///         account's actors in {Keystore}, and returns a 45-byte EIP-1167 minimal proxy pointing to `implementation`.
contract KeystoreProxyInitializer {
    constructor(Keystore keystore, address implementation, Keystore.InitialActor[] memory initialActors) {
        keystore.initializeAccount(initialActors);

        // Return 45-byte EIP-1167 minimal proxy runtime bytecode delegating to `implementation`:
        // 363d3d373d3d3d363d73 <20-byte implementation> 5af43d82803e903d91602b57fd5bf3
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            let impl := and(implementation, 0xffffffffffffffffffffffffffffffffffffffff)
            mstore(ptr, or(shl(176, 0x363d3d373d3d3d363d73), shl(16, impl)))
            mstore(add(ptr, 0x1e), shl(136, 0x5af43d82803e903d91602b57fd5bf3))
            return(ptr, 45)
        }
    }
}

/// @notice Suggested external CREATE2 account factory for EIP-8130.
///         Deploys 45-byte EIP-1167 minimal proxies whose constructor initializes actors directly into {Keystore}
///         via {Keystore.initializeAccount}. Because `(KEYSTORE, implementation, initialActors)` is embedded in
///         `initCode`, the counterfactual address cryptographically commits to the initial actor set across every
///         chain where this factory is deployed at the same deterministic address.
///
/// @dev External to {Keystore} — not required by EIP-8130. Any wallet may use its own external factory as long as
///      its constructor commits `initialActors` into its CREATE2 `initCode` (or salt) and calls
///      {Keystore.initializeAccount}.
///
/// @author Coinbase
contract KeystoreAccountFactory {
    /// @notice The Keystore system contract initialized by created accounts.
    Keystore public immutable KEYSTORE;

    /// @notice Emitted when a new account proxy is deployed.
    event AccountCreated(address indexed account, address indexed implementation, bytes32 userSalt);

    /// @notice `implementation` was the zero address.
    error ZeroImplementation();

    /// @notice `initialActors` was empty.
    error NoInitialActors();

    /// @notice `initialActors` were not strictly ascending by `actorId` (unsorted, duplicate, or zero).
    error ActorsNotSortedOrDuplicate();

    /// @notice An initial actor specified `address(0)` as authenticator.
    error InvalidAuthenticator();

    /// @notice An initial actor specified a zero scope, or a policy scope / `POLICY_AUTHENTICATOR` mismatch.
    error InvalidScope();

    /// @notice CREATE2 failed to deploy the proxy at the predicted address.
    error DeploymentFailed();

    constructor(address keystore) {
        KEYSTORE = Keystore(keystore);
    }

    /// @notice Deploys a 45-byte EIP-1167 proxy pointing to `implementation` and initializes `initialActors` in
    ///         {Keystore}. Idempotent: returns the existing address if code is already deployed there.
    function createAccount(bytes32 userSalt, address implementation, Keystore.InitialActor[] calldata initialActors)
        external
        returns (address account)
    {
        _validateParams(implementation, initialActors);

        bytes memory initCode = _initCode(implementation, initialActors);
        account = _create2Address(userSalt, keccak256(initCode));
        if (account.code.length != 0) return account;

        address deployed;
        assembly ("memory-safe") {
            deployed := create2(0, add(initCode, 0x20), mload(initCode), userSalt)
        }
        if (deployed != account) revert DeploymentFailed();

        emit AccountCreated(account, implementation, userSalt);
    }

    /// @notice Computes the deterministic counterfactual address for `(userSalt, implementation, initialActors)`.
    ///         Applies the same parameter validation as {createAccount} so predicted addresses are always deployable.
    function computeAddress(bytes32 userSalt, address implementation, Keystore.InitialActor[] calldata initialActors)
        external
        view
        returns (address)
    {
        _validateParams(implementation, initialActors);
        bytes memory initCode = _initCode(implementation, initialActors);
        return _create2Address(userSalt, keccak256(initCode));
    }

    function _initCode(address implementation, Keystore.InitialActor[] calldata initialActors)
        private
        view
        returns (bytes memory)
    {
        return abi.encodePacked(
            type(KeystoreProxyInitializer).creationCode, abi.encode(KEYSTORE, implementation, initialActors)
        );
    }

    function _create2Address(bytes32 userSalt, bytes32 initCodeHash) private view returns (address) {
        return
            address(uint160(uint256(keccak256(abi.encodePacked(bytes1(0xff), address(this), userSalt, initCodeHash)))));
    }

    function _validateParams(address implementation, Keystore.InitialActor[] calldata initialActors) private pure {
        if (implementation == address(0)) revert ZeroImplementation();
        if (initialActors.length == 0) revert NoInitialActors();

        bytes32 previousActorId;
        for (uint256 i; i < initialActors.length; i++) {
            Keystore.InitialActor calldata actor = initialActors[i];
            if (actor.actorId <= previousActorId) revert ActorsNotSortedOrDuplicate();
            if (actor.authenticator == address(0)) revert InvalidAuthenticator();
            if (!Scopes.isValidFor(actor.authenticator, actor.scope)) revert InvalidScope();
            previousActorId = actor.actorId;
        }
    }
}
