// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

/// @notice Canonical EIP-8130 actor scope grants (fail-closed uint8 capability bitmask).
///
/// @dev Every bit is an independent capability; no bit implies another. `0x00` grants nothing and is rejected on
///      write. Bits 0–2 are key capabilities checked on protocol paths, bits 3–6 are reserved for future key
///      capabilities (stored verbatim, granting nothing until recognized), and bit 7 marks a policy record.
library Scopes {
    /// @notice Configuration authority: Keystore account changes (`applySignedAccountChanges` / `0x03`) and code
    ///         delegation. Normative invariant: any actor carrying `CONFIG` MUST have `expiry == 0`.
    uint8 internal constant CONFIG = 0x01;

    /// @notice Operational authority: transaction origination (`sender_auth`) and account-level signing
    ///         ([ERC-1271] / {Keystore.validateSignature}). May carry an expiry.
    uint8 internal constant OPERATOR = 0x02;

    /// @notice Gas-payment authority: authorizes paying gas from the account, both for its own transactions
    ///         (self-pay) and as a sponsor of another sender. May carry an expiry.
    uint8 internal constant PAYER = 0x04;

    /// @notice Policy record marker. Valid only as exactly `POLICY` and only with {Keystore.POLICY_AUTHENTICATOR}
    ///         (and vice versa). Grants no key capability; checked during contract execution
    ///         (e.g. {DefaultAccount.executeByPolicy}). May carry an expiry.
    uint8 internal constant POLICY = 0x80;

    /// @notice Every key capability. The implicit EOA self-actor resolves to `OWNER`.
    uint8 internal constant OWNER = CONFIG | OPERATOR | PAYER;

    /// @notice Non-signing sentinel authenticator for policy records (re-exported as
    ///         {Keystore.POLICY_AUTHENTICATOR}).
    address internal constant POLICY_AUTHENTICATOR =
        address(uint160(uint256(keccak256("eip8130.authenticator.policy"))));

    /// @notice Whether `scope` may be written for an actor under `authenticator`: a policy record is exactly
    ///         {POLICY} under {POLICY_AUTHENTICATOR}; every other actor carries a non-zero scope without the policy bit.
    function isValidFor(address authenticator, uint8 scope) internal pure returns (bool) {
        return authenticator == POLICY_AUTHENTICATOR ? scope == POLICY : scope != 0 && (scope & POLICY) == 0;
    }

    /// @notice Whether `scope` grants configuration authority.
    function isConfig(uint8 scope) internal pure returns (bool) {
        return (scope & CONFIG) != 0;
    }

    /// @notice Whether `scope` grants operational authority (transaction origination and ERC-1271 signing).
    function isOperator(uint8 scope) internal pure returns (bool) {
        return (scope & OPERATOR) != 0;
    }

    /// @notice Whether `scope` grants gas-payment authority (self-pay and sponsorship).
    function isPayer(uint8 scope) internal pure returns (bool) {
        return (scope & PAYER) != 0;
    }

    /// @notice Whether `scope` is a policy record.
    function isPolicy(uint8 scope) internal pure returns (bool) {
        return scope == POLICY;
    }
}
