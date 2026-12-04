// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

/// @notice Canonical EIP-8130 actor scope grants (fail-closed uint8 bitmask).
///
/// @dev `0x00` grants nothing and is rejected on write. Every non-zero bit is a pure grant; unknown reserved bits
///      (bits 4–7) are stored verbatim and grant no authority until recognized by a consumer.
library Scopes {
    /// @notice Administrative authority: config changes (`applySignedAccountChanges`), code delegation, transaction
    ///         origination, gas payment (self and sponsor), and ERC-1271 signing.
    ///         Normative invariant: any actor carrying `ADMIN` MUST have `expiry == 0`.
    uint8 internal constant ADMIN = 0x01;

    /// @notice Operational authority: transaction origination, gas payment (self and sponsor), and ERC-1271 signing.
    ///         Cannot perform config changes or code delegation. May carry an expiry.
    uint8 internal constant OPERATOR = 0x02;

    /// @notice Gas-sponsorship authority: may authorize `payer_auth` ONLY when sponsoring another sender
    ///         (`payer != sender`). Cannot originate transactions, sign ERC-1271, or perform config changes.
    ///         May carry an expiry.
    uint8 internal constant SPONSOR = 0x04;

    /// @notice Execution-time policy grant authority: marks a {Keystore.POLICY_AUTHENTICATOR} record as an active
    ///         account policy binding checked during contract execution (e.g. {DefaultAccount.executeByPolicy}).
    ///         Grants no transaction origination, gas payment, ERC-1271 signing, or config-change authority.
    ///         May carry an expiry (protocol-prunable once expired).
    uint8 internal constant POLICY = 0x08;

    // 0x10..0x80 (bits 4–7) are spare, reserved for future pure grants.

    /// @notice Whether `scope` grants administrative authority.
    function isAdmin(uint8 scope) internal pure returns (bool) {
        return (scope & ADMIN) != 0;
    }

    /// @notice Whether `scope` grants operational authority (originating transactions, self-pay, sponsoring,
    ///         and ERC-1271 signing).
    function isOperator(uint8 scope) internal pure returns (bool) {
        return (scope & (ADMIN | OPERATOR)) != 0;
    }

    /// @notice Whether `scope` grants third-party gas sponsorship authority (`payer != sender`).
    function isSponsor(uint8 scope) internal pure returns (bool) {
        return (scope & (ADMIN | OPERATOR | SPONSOR)) != 0;
    }

    /// @notice Whether `scope` grants execution-time policy authority.
    function isPolicy(uint8 scope) internal pure returns (bool) {
        return (scope & POLICY) != 0;
    }
}
