// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

import {Keystore} from "../Keystore.sol";
import {IAuthenticator} from "../interfaces/IAuthenticator.sol";
import {ActorId} from "../libraries/ActorId.sol";

/// @notice Delegates authentication to another account's actor configuration; a single hop only.
///
///         The returned actorId encodes the delegate account AND the capability mask the nested signer was required
///         to hold on it: `mask(1) ‖ 11 zero bytes ‖ delegate(20)`. The registering account chooses which class of
///         the delegate's actors it trusts simply by which {delegateActorId} it authorizes, and grants that actorId
///         whatever scope it wants. E.g. `delegateActorId(B, Scopes.OPERATOR)` accepts any live OPERATOR on B, while
///         `delegateActorId(B, Scopes.OWNER)` accepts only signers holding every key capability on B.
///
///         Because `mask != 0`, delegate actorIds never collide with right-aligned k1 actorIds.
///
///         Data layout: delegate_address (20) || mask (1) || nested_authenticator (20) || nested_data
///
/// @author Coinbase
contract DelegateAuthenticator is IAuthenticator {
    /// @notice The Keystore system contract used to validate the nested (delegate) signature.
    Keystore public immutable KEYSTORE;

    /// @notice The auth data is shorter than the 41-byte delegate + mask + nested-authenticator prefix.
    error InvalidDataLength();

    /// @notice The capability mask was zero.
    error InvalidMask();

    /// @notice The nested authenticator points back to this contract; only one delegation hop is permitted.
    error RecursiveDelegation();

    /// @notice The nested signer failed authentication, expired, or lacks a capability in `mask` on `delegate`.
    error InvalidNestedSignature();

    /// @notice Deploys the authenticator bound to a Keystore instance.
    /// @param keystore Address of the Keystore system contract.
    constructor(address keystore) {
        KEYSTORE = Keystore(keystore);
    }

    /// @notice Authenticates by delegating to another account's actor configuration; only one hop is permitted.
    ///
    /// @param hash The digest being authenticated.
    /// @param data delegate address (20), capability mask (1), then the nested auth blob (nested authenticator
    ///        address then its data).
    ///
    /// @return actorId {delegateActorId}`(delegate, mask)` when the nested signer holds every capability in `mask`.
    function authenticate(bytes32 hash, bytes calldata data) external view returns (bytes32 actorId) {
        if (data.length < 41) revert InvalidDataLength();
        address delegate = address(bytes20(data[:20]));
        uint8 mask = uint8(data[20]);
        if (mask == 0) revert InvalidMask();
        bytes calldata nestedAuth = data[21:];

        // Prevent recursive delegation (only 1 hop permitted).
        if (address(bytes20(nestedAuth[:20])) == address(this)) revert RecursiveDelegation();

        uint8 nestedScope;
        uint48 nestedExpiry;
        try KEYSTORE.authenticateActor(delegate, hash, nestedAuth) returns (bytes32, uint8 scope, uint48 expiry) {
            nestedScope = scope;
            nestedExpiry = expiry;
        } catch {
            revert InvalidNestedSignature();
        }

        if (nestedExpiry != 0 && block.timestamp > nestedExpiry) revert InvalidNestedSignature();
        if ((nestedScope & mask) != mask) revert InvalidNestedSignature();

        return delegateActorId(delegate, mask);
    }

    /// @notice The actorId for `delegate`'s actors holding every capability in `mask`: `mask ‖ 0(11) ‖ delegate`.
    function delegateActorId(address delegate, uint8 mask) public pure returns (bytes32) {
        return bytes32(uint256(mask) << 248) | ActorId.fromAddress(delegate);
    }
}
