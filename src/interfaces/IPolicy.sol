// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

import {Call} from "../accounts/DefaultAccount.sol";

/// @notice A policy validates a Keystore-authorized policy grant's request and returns the calls the account executes.
///
/// @dev Called by the account (`msg.sender`), which has already verified in {Keystore} that `grantId` (`actorId`) is
///      a live, unexpired (`POLICY_AUTHENTICATOR`, `Scopes.POLICY`) actor for `(caller, address(this), policyData)`.
///      Anyone can invoke these hooks directly, so stateful policies MUST key all state by `(msg.sender, grantId)`.
interface IPolicy {
    /// @notice Validates the request and returns the calls the account should execute. Revert to refuse.
    ///
    /// @param grantId    The account-scoped policy grant identifier.
    /// @param caller     The caller bound in the grant (`address(0)` for an open grant).
    /// @param policyData The policy configuration preimage committed to by `grantId`.
    /// @param callData   The caller's per-use request in a policy-defined format.
    ///
    /// @return calls    Calls the account executes in order (may be empty).
    /// @return postData Passed to {onPostExecute} after the calls; empty skips the hook.
    function onExecute(bytes32 grantId, address caller, bytes calldata policyData, bytes calldata callData)
        external
        returns (Call[] memory calls, bytes memory postData);

    /// @notice Post-execution check, for example a balance delta. Revert to undo the whole execution.
    function onPostExecute(bytes32 grantId, bytes calldata postData) external;
}
