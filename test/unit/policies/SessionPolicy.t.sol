// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {DefaultAccount} from "../../../src/accounts/DefaultAccount.sol";
import {Scopes} from "../../../src/libraries/Scopes.sol";
import {RecurringAllowance} from "../../../src/policies/RecurringAllowance.sol";
import {SessionPolicy} from "../../../src/policies/SessionPolicy.sol";
import {KeystoreTest} from "../../lib/KeystoreTest.sol";

contract SessionMockERC20 {
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;

    function mint(address to, uint256 amount) external {
        balanceOf[to] += amount;
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
        return true;
    }

    function transferFrom(address from, address to, uint256 amount) external returns (bool) {
        allowance[from][msg.sender] -= amount;
        balanceOf[from] -= amount;
        balanceOf[to] += amount;
        return true;
    }

    function approve(address spender, uint256 amount) external returns (bool) {
        allowance[msg.sender][spender] = amount;
        return true;
    }
}

contract SessionMockTarget {
    uint256 public value;

    function setValue(uint256 v) external {
        value = v;
    }

    function other(uint256 v) external {
        value = v;
    }

    function adminOnly(uint256 v) external {
        value = v;
    }
}

/// @notice Exercises {SessionPolicy} driven through {DefaultAccount.executeByPolicy} (account-storage JIT grants).
contract SessionPolicyTest is KeystoreTest {
    SessionPolicy internal policy;
    SessionMockERC20 internal token;
    SessionMockTarget internal target;

    address internal account;
    address internal sessionKey = address(0x5E55);
    address internal bob = address(0xB0B);
    address internal mallory = address(0xBAD);

    uint256 internal constant ROOT_PK = 0xA11CE;
    bytes4 internal constant TRANSFER = bytes4(keccak256("transfer(address,uint256)"));
    bytes4 internal constant TRANSFER_FROM = bytes4(keccak256("transferFrom(address,address,uint256)"));
    bytes4 internal constant APPROVE = bytes4(keccak256("approve(address,uint256)"));
    bytes4 internal constant MINT = bytes4(keccak256("mint(address,uint256)"));
    uint40 internal constant WEEK = 7 days;

    uint256 internal saltNonce;
    DefaultAccount.PolicyGrant internal lastGrant;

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

    // ── Target & Selector Gating ──

    function test_target_allowsListedTarget_andRevertsUnlisted() public {
        _prepareGrant(_config(_noLimits(), _anySelectorScopes(address(target))));

        _execute(address(target), 0, abi.encodeCall(SessionMockTarget.setValue, (42)));
        assertEq(target.value(), 42);

        vm.expectRevert(abi.encodeWithSelector(SessionPolicy.TargetNotAllowed.selector, address(token)));
        _execute(address(token), 0, abi.encodeCall(SessionMockERC20.transfer, (bob, 1)));
    }

    function test_selector_allowsListed_andRevertsUnlisted() public {
        _prepareGrant(_config(_noLimits(), _scope(address(target), _sel1(SessionMockTarget.setValue.selector))));

        _execute(address(target), 0, abi.encodeCall(SessionMockTarget.setValue, (7)));
        assertEq(target.value(), 7);

        vm.expectRevert(
            abi.encodeWithSelector(
                SessionPolicy.SelectorNotAllowed.selector, address(target), SessionMockTarget.other.selector
            )
        );
        _execute(address(target), 0, abi.encodeCall(SessionMockTarget.other, (1)));
    }

    // ── TokenLimit Cases 1, 2, 3 & Recipient Gating ──

    function test_case1_tokenLimitOnly() public {
        _prepareGrant(_config(_limit(address(token), 500e18, WEEK), _noScopes()));

        _execute(address(token), 0, abi.encodeCall(SessionMockERC20.transfer, (bob, 300e18)));
        assertEq(token.balanceOf(bob), 300e18);

        _execute(address(token), 0, abi.encodeCall(SessionMockERC20.approve, (bob, 10e18)));
        assertEq(token.allowance(account, bob), 10e18);

        vm.expectRevert(abi.encodeWithSelector(SessionPolicy.SelectorNotAllowed.selector, address(token), MINT));
        _execute(address(token), 0, abi.encodeCall(SessionMockERC20.mint, (bob, 1)));
    }

    function test_case2_anySelectorOnLimitedToken() public {
        _prepareGrant(_config(_limit(address(token), 500e18, WEEK), _anySelectorScopes(address(token))));

        _execute(address(token), 0, abi.encodeCall(SessionMockERC20.mint, (bob, 1e18)));
        _execute(address(token), 0, abi.encodeCall(SessionMockERC20.transfer, (bob, 400e18)));

        vm.expectRevert(abi.encodeWithSelector(RecurringAllowance.ExceededAllowance.selector, 600e18, 500e18));
        _execute(address(token), 0, abi.encodeCall(SessionMockERC20.transfer, (bob, 200e18)));
    }

    function test_case3_explicitSelectors() public {
        _prepareGrant(_config(_limit(address(token), 500e18, WEEK), _scope(address(token), _sel2(TRANSFER, MINT))));

        _execute(address(token), 0, abi.encodeCall(SessionMockERC20.mint, (bob, 1e18)));
        _execute(address(token), 0, abi.encodeCall(SessionMockERC20.transfer, (bob, 100e18)));

        vm.expectRevert(abi.encodeWithSelector(SessionPolicy.SelectorNotAllowed.selector, address(token), APPROVE));
        _execute(address(token), 0, abi.encodeCall(SessionMockERC20.approve, (bob, 1)));
    }

    function test_recipientGating_transferAndApprove() public {
        _prepareGrant(_config(_limitTo(address(token), 500e18, WEEK, _addr1(bob)), _noScopes()));

        _execute(address(token), 0, abi.encodeCall(SessionMockERC20.transfer, (bob, 100e18)));
        assertEq(token.balanceOf(bob), 100e18);

        vm.expectRevert(
            abi.encodeWithSelector(SessionPolicy.RecipientNotAllowed.selector, address(token), TRANSFER, mallory)
        );
        _execute(address(token), 0, abi.encodeCall(SessionMockERC20.transfer, (mallory, 1)));

        vm.expectRevert(
            abi.encodeWithSelector(SessionPolicy.RecipientNotAllowed.selector, address(token), APPROVE, mallory)
        );
        _execute(address(token), 0, abi.encodeCall(SessionMockERC20.approve, (mallory, 1)));
    }

    // ── Recurring, One-Time & Native-ETH Limits ──

    function test_recurringLimit_resetsNextPeriod() public {
        _prepareGrant(_config(_limit(address(token), 500e18, WEEK), _noScopes()));

        _execute(address(token), 0, abi.encodeCall(SessionMockERC20.transfer, (bob, 500e18)));
        vm.warp(block.timestamp + WEEK);
        _execute(address(token), 0, abi.encodeCall(SessionMockERC20.transfer, (bob, 400e18)));
        assertEq(token.balanceOf(bob), 900e18);
    }

    function test_oneTimeLimit_neverResets() public {
        _prepareGrant(_config(_limit(address(token), 500e18, 0), _noScopes()));
        _execute(address(token), 0, abi.encodeCall(SessionMockERC20.transfer, (bob, 300e18)));

        vm.warp(block.timestamp + 365 days);
        vm.expectRevert(abi.encodeWithSelector(RecurringAllowance.ExceededAllowance.selector, 600e18, 500e18));
        _execute(address(token), 0, abi.encodeCall(SessionMockERC20.transfer, (bob, 300e18)));
    }

    function test_nativeLimit_andFailClosedWhenAbsent() public {
        _prepareGrant(_config(_limit(address(0), 1 ether, WEEK), _anySelectorScopes(bob)));
        _execute(bob, 0.6 ether, "");
        assertEq(bob.balance, 0.6 ether);

        vm.expectRevert(abi.encodeWithSelector(RecurringAllowance.ExceededAllowance.selector, 1.2 ether, 1 ether));
        _execute(bob, 0.6 ether, "");

        _prepareGrant(_config(_noLimits(), _anySelectorScopes(bob)));
        vm.expectRevert(abi.encodeWithSelector(SessionPolicy.NativeValueNotAllowed.selector, 1 ether));
        _execute(bob, 1 ether, "");
    }

    // ── Open grant rejection & worked example ──

    function test_openGrantRejected() public {
        DefaultAccount.PolicyGrant memory openGrant = DefaultAccount.PolicyGrant({
            caller: address(0),
            policy: address(policy),
            validAfter: 0,
            salt: bytes32(++saltNonce),
            policyData: _config(_noLimits(), _anySelectorScopes(address(target)))
        });
        bytes32 actorId = DefaultAccount(payable(account)).computePolicyActorId(openGrant);
        _authorizeActorWithScope(account, ROOT_PK, actorId, keystore.POLICY_AUTHENTICATOR(), Scopes.POLICY);

        vm.expectRevert(SessionPolicy.OpenGrantNotSupported.selector);
        DefaultAccount(payable(account))
            .executeByPolicy(openGrant, _actions1(address(target), 0, abi.encodeCall(SessionMockTarget.setValue, (1))));
    }

    /// @notice Authorizing "$10/mo for 12 months", letting it expire, and renewing for Year 2 with the same grant
    ///         parameters reuses the exact same `actorId` and overwrites the exact same storage slots in both
    ///         `Keystore` and `SessionPolicy` (zero new slots allocated).
    function test_subscriptionRenewal_overwritesSameKeystoreAndSpendSlot() public {
        SessionMockERC20 usdc = new SessionMockERC20();
        usdc.mint(account, 1_000e6);
        uint40 month = 30 days;
        uint48 year1Expiry = uint48(block.timestamp + 360 days);

        DefaultAccount.PolicyGrant memory subGrant = DefaultAccount.PolicyGrant({
            caller: sessionKey,
            policy: address(policy),
            validAfter: 0,
            salt: bytes32(uint256(0x50B)),
            policyData: _config(_limitTo(address(usdc), 10e6, month, _addr1(bob)), _noScopes())
        });
        bytes32 actorId = DefaultAccount(payable(account)).computePolicyActorId(subGrant);
        _authorizeActorWithExpiry(
            account, ROOT_PK, actorId, keystore.POLICY_AUTHENTICATOR(), Scopes.POLICY, year1Expiry
        );

        bytes memory pull10 = _actions1(address(usdc), 0, abi.encodeCall(SessionMockERC20.transfer, (bob, 10e6)));

        // Month 1 pull initializes the Keystore & SessionPolicy slots.
        vm.prank(sessionKey);
        DefaultAccount(payable(account)).executeByPolicy(subGrant, pull10);
        assertEq(usdc.balanceOf(bob), 10e6);

        // Advance past Year 1 expiry: grant is dead and rejected.
        vm.warp(year1Expiry + 1);
        vm.prank(sessionKey);
        vm.expectRevert(abi.encodeWithSelector(DefaultAccount.PolicyGrantNotAuthorized.selector, actorId));
        DefaultAccount(payable(account)).executeByPolicy(subGrant, pull10);

        // Renew for Year 2 with the exact same `actorId`: overwrites existing Keystore & SessionPolicy slots!
        bytes32 keystoreActorSlot = keccak256(abi.encode(account, keccak256(abi.encode(actorId, uint256(0)))));
        assertTrue(vm.load(address(keystore), keystoreActorSlot) != bytes32(0));

        uint48 year2Expiry = year1Expiry + 1 + 360 days;
        vm.record();
        _authorizeActorWithExpiry(
            account, ROOT_PK, actorId, keystore.POLICY_AUTHENTICATOR(), Scopes.POLICY, year2Expiry
        );
        vm.prank(sessionKey);
        DefaultAccount(payable(account)).executeByPolicy(subGrant, pull10);

        (, bytes32[] memory policyWrites) = vm.accesses(address(policy));
        assertEq(policyWrites.length, 1); // Overwrote the single existing PeriodUsage slot
        assertEq(usdc.balanceOf(bob), 20e6);
    }

    function test_workedExample_fullTokenAccess_monthlyUsdc_appSelectors() public {
        SessionMockERC20 usdc = new SessionMockERC20();
        usdc.mint(account, 1_000e6);
        uint40 monthPeriod = 30 days;

        SessionPolicy.TokenLimit[] memory limits = _limit(address(usdc), 5e6, monthPeriod);
        SessionPolicy.CallScope[] memory scopes = new SessionPolicy.CallScope[](2);
        scopes[0] = SessionPolicy.CallScope({target: address(token), selectors: new bytes4[](0)});
        scopes[1] = SessionPolicy.CallScope({
            target: address(target),
            selectors: _sel2(SessionMockTarget.setValue.selector, SessionMockTarget.other.selector)
        });

        _prepareGrant(_config(limits, scopes));

        _execute(address(token), 0, abi.encodeCall(SessionMockERC20.transfer, (bob, 750_000e18)));
        _execute(address(usdc), 0, abi.encodeCall(SessionMockERC20.transfer, (bob, 3e6)));
        _execute(address(target), 0, abi.encodeCall(SessionMockTarget.setValue, (3)));
        assertEq(target.value(), 3);

        vm.expectRevert(abi.encodeWithSelector(RecurringAllowance.ExceededAllowance.selector, 6e6, 5e6));
        _execute(address(usdc), 0, abi.encodeCall(SessionMockERC20.transfer, (bob, 3e6)));

        vm.expectRevert(
            abi.encodeWithSelector(
                SessionPolicy.SelectorNotAllowed.selector, address(target), SessionMockTarget.adminOnly.selector
            )
        );
        _execute(address(target), 0, abi.encodeCall(SessionMockTarget.adminOnly, (9)));

        vm.warp(block.timestamp + monthPeriod);
        _execute(address(usdc), 0, abi.encodeCall(SessionMockERC20.transfer, (bob, 4e6)));
        assertEq(usdc.balanceOf(bob), 7e6);
    }

    function test_configValidationErrors() public {
        _prepareGrant(_config(_limit(address(token), 0, WEEK), _noScopes()));
        vm.expectRevert(abi.encodeWithSelector(SessionPolicy.ZeroLimit.selector, address(token)));
        _execute(address(token), 0, abi.encodeCall(SessionMockERC20.transfer, (bob, 1)));

        _prepareGrant(_config(_noLimits(), _anySelectorScopes(account)));
        vm.expectRevert(SessionPolicy.SelfTargetNotAllowed.selector);
        _execute(account, 0, "");
    }

    // ── Helpers ──

    function _prepareGrant(bytes memory policyData) internal returns (bytes32 grantId) {
        lastGrant = DefaultAccount.PolicyGrant({
            caller: sessionKey,
            policy: address(policy),
            validAfter: 0,
            salt: bytes32(++saltNonce),
            policyData: policyData
        });
        grantId = DefaultAccount(payable(account)).computePolicyActorId(lastGrant);
        _authorizeActorWithScope(account, ROOT_PK, grantId, keystore.POLICY_AUTHENTICATOR(), Scopes.POLICY);
    }

    function _execute(address t, uint256 value, bytes memory data) internal {
        vm.prank(sessionKey);
        DefaultAccount(payable(account)).executeByPolicy(lastGrant, _actions1(t, value, data));
    }

    function _actions1(address t, uint256 value, bytes memory data) internal pure returns (bytes memory) {
        SessionPolicy.Action[] memory actions = new SessionPolicy.Action[](1);
        actions[0] = SessionPolicy.Action({target: t, value: value, data: data});
        return abi.encode(actions);
    }

    function _config(SessionPolicy.TokenLimit[] memory limits, SessionPolicy.CallScope[] memory scopes)
        internal
        pure
        returns (bytes memory)
    {
        return abi.encode(SessionPolicy.Config({chainId: 0, tokenLimits: limits, callScopes: scopes, salt: bytes32(0)}));
    }

    function _noLimits() internal pure returns (SessionPolicy.TokenLimit[] memory) {
        return new SessionPolicy.TokenLimit[](0);
    }

    function _noScopes() internal pure returns (SessionPolicy.CallScope[] memory) {
        return new SessionPolicy.CallScope[](0);
    }

    function _noRecipients() internal pure returns (address[] memory) {
        return new address[](0);
    }

    function _addr1(address a) internal pure returns (address[] memory arr) {
        arr = new address[](1);
        arr[0] = a;
    }

    function _limit(address tkn, uint256 lim, uint40 period)
        internal
        pure
        returns (SessionPolicy.TokenLimit[] memory limits)
    {
        limits = new SessionPolicy.TokenLimit[](1);
        limits[0] = SessionPolicy.TokenLimit({token: tkn, limit: lim, period: period, recipients: _noRecipients()});
    }

    function _limitTo(address tkn, uint256 lim, uint40 period, address[] memory recipients)
        internal
        pure
        returns (SessionPolicy.TokenLimit[] memory limits)
    {
        limits = new SessionPolicy.TokenLimit[](1);
        limits[0] = SessionPolicy.TokenLimit({token: tkn, limit: lim, period: period, recipients: recipients});
    }

    function _sel1(bytes4 a) internal pure returns (bytes4[] memory s) {
        s = new bytes4[](1);
        s[0] = a;
    }

    function _sel2(bytes4 a, bytes4 b) internal pure returns (bytes4[] memory s) {
        s = new bytes4[](2);
        s[0] = a;
        s[1] = b;
    }

    function _anySelectorScopes(address t) internal pure returns (SessionPolicy.CallScope[] memory scopes) {
        scopes = new SessionPolicy.CallScope[](1);
        scopes[0] = SessionPolicy.CallScope({target: t, selectors: new bytes4[](0)});
    }

    function _scope(address t, bytes4[] memory selectors)
        internal
        pure
        returns (SessionPolicy.CallScope[] memory scopes)
    {
        scopes = new SessionPolicy.CallScope[](1);
        scopes[0] = SessionPolicy.CallScope({target: t, selectors: selectors});
    }
}
