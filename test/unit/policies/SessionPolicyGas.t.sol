// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {console} from "forge-std/Test.sol";

import {DefaultAccount} from "../../../src/accounts/DefaultAccount.sol";
import {SessionPolicy} from "../../../src/policies/SessionPolicy.sol";
import {KeystoreTest} from "../../lib/KeystoreTest.sol";
import {SessionMockERC20, SessionMockTarget} from "./SessionPolicy.t.sol";

/// @notice Gas benchmarks for {SessionPolicy} driven through {DefaultAccount.executeByPolicy}.
contract SessionPolicyGasTest is KeystoreTest {
    SessionPolicy internal policy;
    SessionMockERC20 internal token;
    SessionMockTarget internal target;

    address internal account;
    address internal sessionKey = address(0x5E55);
    address internal bob = address(0xB0B);

    uint256 internal constant ROOT_PK = 0xA11CE;
    uint40 internal constant WEEK = 7 days;

    uint256 internal saltNonce;
    DefaultAccount.PolicyGrant internal lastGrant;
    bytes internal lastAdminSig;

    function setUp() public override {
        super.setUp();
        vm.warp(1_700_000_000);

        policy = new SessionPolicy();
        token = new SessionMockERC20();
        target = new SessionMockTarget();

        (account,) = _createK1Account(ROOT_PK);
        token.mint(account, 1_000_000e18);
        vm.deal(account, 100 ether);
    }

    function test_gas_executeByPolicy_jitAndRepeat() public {
        SessionPolicy.TokenLimit[] memory limits = new SessionPolicy.TokenLimit[](1);
        limits[0] = SessionPolicy.TokenLimit({
            token: address(token), limit: 500e18, period: WEEK, recipients: new address[](0)
        });

        lastGrant = DefaultAccount.PolicyGrant({
            caller: sessionKey,
            policy: address(policy),
            validAfter: 0,
            validBefore: 0,
            salt: bytes32(++saltNonce),
            policyData: abi.encode(
                SessionPolicy.Config({
                    chainId: 0, tokenLimits: limits, callScopes: new SessionPolicy.CallScope[](0), salt: bytes32(0)
                })
            )
        });
        bytes32 grantId = DefaultAccount(payable(account)).computePolicyGrantId(lastGrant);
        lastAdminSig = _wrapLocal(_buildK1Auth(ROOT_PK, keystore.replaySafeHash(account, block.chainid, grantId)));

        SessionPolicy.Action[] memory actions = new SessionPolicy.Action[](1);
        actions[0] = SessionPolicy.Action({
            target: address(token), value: 0, data: abi.encodeCall(SessionMockERC20.transfer, (bob, 1e18))
        });
        bytes memory cd = abi.encode(actions);

        vm.prank(sessionKey);
        uint256 g0 = gasleft();
        DefaultAccount(payable(account)).executeByPolicy(lastGrant, lastAdminSig, cd);
        uint256 jitGas = g0 - gasleft();

        vm.prank(sessionKey);
        g0 = gasleft();
        DefaultAccount(payable(account)).executeByPolicy(lastGrant, "", cd);
        uint256 repeatGas = g0 - gasleft();

        console.log("executeByPolicy (JIT first use):", jitGas);
        console.log("executeByPolicy (repeat, no sig):", repeatGas);
    }
}
