// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Test} from "forge-std/Test.sol";
import {Scopes} from "../../../src/libraries/Scopes.sol";

/// @notice Unit tests for the fail-closed `uint8` Scopes bitmask (ADMIN 0x01, OPERATOR 0x02, SPONSOR 0x04, POLICY 0x08).
contract ScopesTest is Test {
    function test_bitLayout() public pure {
        assertEq(Scopes.ADMIN, uint8(0x01));
        assertEq(Scopes.OPERATOR, uint8(0x02));
        assertEq(Scopes.SPONSOR, uint8(0x04));
        assertEq(Scopes.POLICY, uint8(0x08));
    }

    /// @notice Fail-closed: scope == 0 grants nothing.
    function test_zeroScope_grantsNothing() public pure {
        assertFalse(Scopes.isAdmin(0));
        assertFalse(Scopes.isOperator(0));
        assertFalse(Scopes.isSponsor(0));
        assertFalse(Scopes.isPolicy(0));
    }

    function test_admin_impliesOperatorAndSponsor_notPolicy() public pure {
        assertTrue(Scopes.isAdmin(Scopes.ADMIN));
        assertTrue(Scopes.isOperator(Scopes.ADMIN));
        assertTrue(Scopes.isSponsor(Scopes.ADMIN));
        assertFalse(Scopes.isPolicy(Scopes.ADMIN));
    }

    function test_operator_impliesSponsorButNotAdminOrPolicy() public pure {
        assertFalse(Scopes.isAdmin(Scopes.OPERATOR));
        assertTrue(Scopes.isOperator(Scopes.OPERATOR));
        assertTrue(Scopes.isSponsor(Scopes.OPERATOR));
        assertFalse(Scopes.isPolicy(Scopes.OPERATOR));
    }

    function test_sponsor_grantsOnlySponsor() public pure {
        assertFalse(Scopes.isAdmin(Scopes.SPONSOR));
        assertFalse(Scopes.isOperator(Scopes.SPONSOR));
        assertTrue(Scopes.isSponsor(Scopes.SPONSOR));
        assertFalse(Scopes.isPolicy(Scopes.SPONSOR));
    }

    function test_policy_grantsOnlyPolicy() public pure {
        assertFalse(Scopes.isAdmin(Scopes.POLICY));
        assertFalse(Scopes.isOperator(Scopes.POLICY));
        assertFalse(Scopes.isSponsor(Scopes.POLICY));
        assertTrue(Scopes.isPolicy(Scopes.POLICY));
    }

    function test_reservedBitsAlone_grantNothing(uint8 reservedOnly) public pure {
        uint8 scope = reservedOnly & ~uint8(Scopes.ADMIN | Scopes.OPERATOR | Scopes.SPONSOR | Scopes.POLICY);
        assertFalse(Scopes.isAdmin(scope));
        assertFalse(Scopes.isOperator(scope));
        assertFalse(Scopes.isSponsor(scope));
        assertFalse(Scopes.isPolicy(scope));
    }

    function test_predicates_matchBitwiseDefinitions(uint8 scope) public pure {
        assertEq(Scopes.isAdmin(scope), (scope & Scopes.ADMIN) != 0);
        assertEq(Scopes.isOperator(scope), (scope & (Scopes.ADMIN | Scopes.OPERATOR)) != 0);
        assertEq(Scopes.isSponsor(scope), (scope & (Scopes.ADMIN | Scopes.OPERATOR | Scopes.SPONSOR)) != 0);
        assertEq(Scopes.isPolicy(scope), (scope & Scopes.POLICY) != 0);
    }
}
