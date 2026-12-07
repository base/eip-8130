// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Test} from "forge-std/Test.sol";
import {Scopes} from "../../../src/libraries/Scopes.sol";

/// @notice Unit tests for the fail-closed `uint8` Scopes capability bitmask
///         (CONFIG 0x01, OPERATOR 0x02, PAYER 0x04; OWNER = 0x07; bits 3–7 reserved).
contract ScopesTest is Test {
    function test_bitLayout() public pure {
        assertEq(Scopes.CONFIG, uint8(0x01));
        assertEq(Scopes.OPERATOR, uint8(0x02));
        assertEq(Scopes.PAYER, uint8(0x04));
        assertEq(Scopes.OWNER, uint8(0x07));
    }

    /// @notice Fail-closed: scope == 0 grants nothing.
    function test_zeroScope_grantsNothing() public pure {
        assertFalse(Scopes.isConfig(0));
        assertFalse(Scopes.isOperator(0));
        assertFalse(Scopes.isPayer(0));
    }

    function test_owner_grantsEveryKeyCapability() public pure {
        assertTrue(Scopes.isConfig(Scopes.OWNER));
        assertTrue(Scopes.isOperator(Scopes.OWNER));
        assertTrue(Scopes.isPayer(Scopes.OWNER));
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

    function test_reservedBitsAlone_grantNothing(uint8 reservedOnly) public pure {
        uint8 scope = reservedOnly & ~Scopes.OWNER;
        assertFalse(Scopes.isConfig(scope));
        assertFalse(Scopes.isOperator(scope));
        assertFalse(Scopes.isPayer(scope));
    }

    function test_predicates_matchBitwiseDefinitions(uint8 scope) public pure {
        assertEq(Scopes.isConfig(scope), (scope & Scopes.CONFIG) != 0);
        assertEq(Scopes.isOperator(scope), (scope & Scopes.OPERATOR) != 0);
        assertEq(Scopes.isPayer(scope), (scope & Scopes.PAYER) != 0);
    }

    /// @notice Write-time validity: any non-zero scope.
    function test_isValid(uint8 scope) public pure {
        assertEq(Scopes.isValid(scope), scope != 0);
    }
}
