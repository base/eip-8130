// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

/// @notice Canonical EIP-8130 actor scope grants (fail-closed uint8 capability bitmask).
///
/// @dev Every bit is an independent capability; no bit implies another. Bits 0–2 are key capabilities checked on
///      protocol paths; bits 3–7 are reserved for future capabilities (stored verbatim, granting nothing until
///      recognized). `0x00` grants no protocol capability: such an actor is a record the account itself
///      interprets (for example, a policy grant).
library Scopes {
    /// @notice Configuration authority: Keystore account changes (`applySignedAccountChanges` / `0x03`) and code
    ///         delegation.
    uint8 internal constant CONFIG = 0x01;

    /// @notice Operational authority: transaction origination (`sender_auth`) and account-level signing
    ///         ([ERC-1271] / {Keystore.validateSignature}).
    uint8 internal constant OPERATOR = 0x02;

    /// @notice Gas-payment authority: authorizes paying gas from the account, both for its own transactions
    ///         (self-pay) and as a sponsor of another sender.
    uint8 internal constant PAYER = 0x04;

    /// @notice Every key capability. The implicit EOA self-actor resolves to `OWNER`.
    uint8 internal constant OWNER = CONFIG | OPERATOR | PAYER;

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
}
