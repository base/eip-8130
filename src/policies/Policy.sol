// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Call} from "../accounts/DefaultAccount.sol";
import {IPolicy} from "../interfaces/IPolicy.sol";

/// @title Policy
///
/// @notice Minimal base for {IPolicy} implementations used with Keystore-backed policy grants.
///
/// @dev The account (`msg.sender`) verifies live Keystore authorization (`POLICY_AUTHENTICATOR` + `Scopes.POLICY` +
///      expiry), caller binding, and `validAfter` before invoking these hooks, then executes the returned calls.
///      Hooks are permissionless, so stateful policies MUST key all state by `(msg.sender, grantId)`.
abstract contract Policy is IPolicy {
    /// @inheritdoc IPolicy
    function onExecute(bytes32 grantId, address caller, bytes calldata policyData, bytes calldata callData)
        external
        returns (Call[] memory calls, bytes memory postData)
    {
        return _onExecute(msg.sender, grantId, caller, policyData, callData);
    }

    /// @inheritdoc IPolicy
    function onPostExecute(bytes32 grantId, bytes calldata postData) external {
        _onPostExecute(msg.sender, grantId, postData);
    }

    /// @dev Policy-specific execute logic. Revert to refuse.
    function _onExecute(
        address account,
        bytes32 grantId,
        address caller,
        bytes calldata policyData,
        bytes calldata callData
    ) internal virtual returns (Call[] memory calls, bytes memory postData);

    /// @dev Policy-specific post-execute check. Default no-op.
    function _onPostExecute(address account, bytes32 grantId, bytes calldata postData) internal virtual {
        account;
        grantId;
        postData;
    }
}
