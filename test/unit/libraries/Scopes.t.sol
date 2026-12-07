// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Test} from "forge-std/Test.sol";
import {Scopes} from "../../../src/libraries/Scopes.sol";

/// @notice Unit tests for the fail-closed `uint8` Scopes capability bitmask
///         (CONFIG 0x01, OPERATOR 0x02, PAYER 0x04, POLICY 0x80; OWNER = 0x07).
contract ScopesTest is Test {
    function test_bitLayout() public pure {
        assertEq(Scopes.CONFIG, uint8(0x01));
        assertEq(Scopes.OPERATOR, uint8(0x02));
        assertEq(Scopes.PAYER, uint8(0x04));
        assertEq(Scopes.POLICY, uint8(0x80));
        assertEq(Scopes.OWNER, uint8(0x07));
    }

    /// @notice Fail-closed: scope == 0 grants nothing.
    function test_zeroScope_grantsNothing() public pure {
        assertFalse(Scopes.isConfig(0));
        assertFalse(Scopes.isOperator(0));
        assertFalse(Scopes.isPayer(0));
        assertFalse(Scopes.isPolicy(0));
    }

    function test_owner_grantsEveryKeyCapability_notPolicy() public pure {
        assertTrue(Scopes.isConfig(Scopes.OWNER));
        assertTrue(Scopes.isOperator(Scopes.OWNER));
        assertTrue(Scopes.isPayer(Scopes.OWNER));
        assertFalse(Scopes.isPolicy(Scopes.OWNER));
    }

    /// @notice No capability implies another.
    function test_capabilities_areIndependent() public pure {
        assertTrue(Scopes.isConfig(Scopes.CONFIG));
        assertFalse(Scopes.isOperator(Scopes.CONFIG));
        assertFalse(Scopes.isPayer(Scopes.CONFIG));

        assertFalse(Scopes.isConfig(Scopes.OPERATOR));
        assertTrue(Scopes.isOperator(Scopes.OPERATOR));
        assertFalse(Scopes.isPayer(Scopes.OPERATOR));

        assertFalse(Scopes.isConfig(Scopes.PAYER));
        assertFalse(Scopes.isOperator(Scopes.PAYER));
        assertTrue(Scopes.isPayer(Scopes.PAYER));
    }

    function test_policy_isExactRecordMarker() public pure {
        assertTrue(Scopes.isPolicy(Scopes.POLICY));
        assertFalse(Scopes.isConfig(Scopes.POLICY));
        assertFalse(Scopes.isOperator(Scopes.POLICY));
        assertFalse(Scopes.isPayer(Scopes.POLICY));
        assertFalse(Scopes.isPolicy(Scopes.POLICY | Scopes.OPERATOR));
    }

    function test_reservedBitsAlone_grantNothing(uint8 reservedOnly) public pure {
        uint8 scope = reservedOnly & ~uint8(Scopes.OWNER | Scopes.POLICY);
        assertFalse(Scopes.isConfig(scope));
        assertFalse(Scopes.isOperator(scope));
        assertFalse(Scopes.isPayer(scope));
        assertFalse(Scopes.isPolicy(scope));
    }

    function test_predicates_matchBitwiseDefinitions(uint8 scope) public pure {
        assertEq(Scopes.isConfig(scope), (scope & Scopes.CONFIG) != 0);
        assertEq(Scopes.isOperator(scope), (scope & Scopes.OPERATOR) != 0);
        assertEq(Scopes.isPayer(scope), (scope & Scopes.PAYER) != 0);
        assertEq(Scopes.isPolicy(scope), scope == Scopes.POLICY);
    }

    /// @notice Write-time validity: policy records are exactly POLICY under POLICY_AUTHENTICATOR; every other actor
    ///         is non-zero without the policy bit.
    function test_isValidFor(address authenticator, uint8 scope) public pure {
        bool expected = authenticator == Scopes.POLICY_AUTHENTICATOR
            ? scope == Scopes.POLICY
            : scope != 0 && (scope & Scopes.POLICY) == 0;
        assertEq(Scopes.isValidFor(authenticator, scope), expected);
    }

    function test_isValidFor_examples(address authenticator) public pure {
        vm.assume(authenticator != Scopes.POLICY_AUTHENTICATOR);
        assertTrue(Scopes.isValidFor(Scopes.POLICY_AUTHENTICATOR, Scopes.POLICY));
        assertFalse(Scopes.isValidFor(Scopes.POLICY_AUTHENTICATOR, Scopes.OPERATOR));
        assertFalse(Scopes.isValidFor(Scopes.POLICY_AUTHENTICATOR, 0));
        assertTrue(Scopes.isValidFor(authenticator, Scopes.OWNER));
        assertFalse(Scopes.isValidFor(authenticator, Scopes.POLICY));
        assertFalse(Scopes.isValidFor(authenticator, Scopes.POLICY | Scopes.OPERATOR));
        assertFalse(Scopes.isValidFor(authenticator, 0));
    }
}
