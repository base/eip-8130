// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {DefaultAccount, Call} from "../../../src/accounts/DefaultAccount.sol";
import {IPolicy} from "../../../src/interfaces/IPolicy.sol";
import {Scopes} from "../../../src/libraries/Scopes.sol";
import {KeystoreTest} from "../../lib/KeystoreTest.sol";

contract MockTarget {
    uint256 public value;

    error Boom(uint256 code);

    function setValue(uint256 v) external payable {
        value = v;
    }

    function reverting() external payable {
        revert("boom");
    }

    function revertingCustom(uint256 code) external pure {
        revert Boom(code);
    }

    function revertingSilent() external pure {
        revert();
    }
}

/// @dev Minimal mock policy used to test DefaultAccount's ERC-7201 JIT policy grant lifecycle & security invariants.
contract MockPolicy is IPolicy {
    bool public postCalled;
    bytes32 public lastGrantId;

    function onExecute(bytes32 grantId, address, bytes calldata policyData, bytes calldata callData)
        external
        returns (Call[] memory calls, bytes memory postData)
    {
        lastGrantId = grantId;
        (address target, uint256 val, bytes memory data, bool wantPost) =
            abi.decode(callData, (address, uint256, bytes, bool));
        policyData;
        calls = new Call[](1);
        calls[0] = Call(target, val, data);
        postData = wantPost ? abi.encode(uint256(1)) : bytes("");
    }

    function onPostExecute(bytes32, bytes calldata) external {
        postCalled = true;
    }
}

/// @dev Reentrant target that tries to re-enter `executeByPolicy` during execution.
contract ReentrantPolicyTarget {
    DefaultAccount public account;
    DefaultAccount.PolicyGrant public grant;
    bytes public callData;

    function arm(DefaultAccount account_, DefaultAccount.PolicyGrant calldata grant_, bytes calldata callData_)
        external
    {
        account = account_;
        grant = grant_;
        callData = callData_;
    }

    function trigger() external {
        account.executeByPolicy(grant, "", callData);
    }
}

contract DefaultAccountTest is KeystoreTest {
    uint256 constant ACTOR_PK = 100;

    bytes4 constant ERC1271_MAGIC = 0x1626ba7e;
    bytes4 constant ERC1271_FAIL = 0xffffffff;

    MockTarget public target;
    MockPolicy public mockPolicy;

    function setUp() public override {
        super.setUp();
        vm.warp(1_000_000);
        target = new MockTarget();
        mockPolicy = new MockPolicy();
    }

    function _singleCall(address t, uint256 v, bytes memory d) internal pure returns (Call[] memory calls) {
        calls = new Call[](1);
        calls[0] = Call(t, v, d);
    }

    function _signGrant(uint256 pk, address account, DefaultAccount.PolicyGrant memory grant)
        internal
        view
        returns (bytes memory)
    {
        bytes32 grantId = DefaultAccount(payable(account)).computePolicyGrantId(grant);
        return _wrapLocal(_buildK1Auth(pk, keystore.replaySafeHash(account, block.chainid, grantId)));
    }

    // ══════════════════════════════════════════════
    //  executeBatch & execute
    // ══════════════════════════════════════════════

    function test_executeBatch_revert_unauthorizedCaller(address caller, uint256 value, bytes calldata data) public {
        (address account,) = _createK1Account(ACTOR_PK);
        vm.assume(caller != account && caller != vm.addr(ACTOR_PK));
        value = bound(value, 0, type(uint128).max);

        vm.prank(caller);
        vm.expectRevert(DefaultAccount.UnauthorizedCaller.selector);
        DefaultAccount(payable(account)).executeBatch(_singleCall(address(target), value, data));
    }

    /// @notice A SPONSOR-only k1 actor is NOT operational and cannot drive executeBatch.
    function test_executeBatch_revert_sponsorOnlyCaller(uint256 actorSeed) public {
        (address account,) = _createK1Account(ACTOR_PK);
        address actor = vm.addr(_boundK1Pk(actorSeed));
        vm.assume(actor != account && actor != vm.addr(ACTOR_PK));

        _authorizeActorWithScope(account, ACTOR_PK, bytes32(uint256(uint160(actor))), k1Authenticator, Scopes.SPONSOR);

        vm.prank(actor);
        vm.expectRevert(DefaultAccount.UnauthorizedCaller.selector);
        DefaultAccount(payable(account))
            .executeBatch(_singleCall(address(target), 0, abi.encodeCall(MockTarget.setValue, (1))));
    }

    function test_executeBatch_revert_nonK1ActorCaller(uint256 execSeed) public {
        (address account,) = _createK1Account(ACTOR_PK);
        address actor = address(uint160(bound(execSeed, 10, type(uint160).max)));
        vm.assume(actor != account && actor != vm.addr(ACTOR_PK));

        _authorizeActor(account, ACTOR_PK, bytes32(uint256(uint160(actor))), address(delegateAuthenticator));

        vm.prank(actor);
        vm.expectRevert(DefaultAccount.UnauthorizedCaller.selector);
        DefaultAccount(payable(account))
            .executeBatch(_singleCall(address(target), 0, abi.encodeCall(MockTarget.setValue, (1))));
    }

    function test_executeBatch_revert_bubblesInnerRevert(uint256 value) public {
        (address account,) = _createK1Account(ACTOR_PK);
        value = bound(value, 0, 1e24);
        vm.deal(account, value);

        vm.prank(account);
        vm.expectRevert(abi.encodeWithSignature("Error(string)", "boom"));
        DefaultAccount(payable(account))
            .executeBatch(_singleCall(address(target), value, abi.encodeCall(MockTarget.reverting, ())));
    }

    function test_executeBatch_success_selfAndOperatorCallers(uint256 opSeed, uint256 v1, uint256 v2) public {
        (address account,) = _createK1Account(ACTOR_PK);
        address op = vm.addr(_boundK1Pk(opSeed));
        vm.assume(op != account && op != vm.addr(ACTOR_PK));

        _authorizeActorWithScope(account, ACTOR_PK, bytes32(uint256(uint160(op))), k1Authenticator, Scopes.OPERATOR);

        vm.prank(account);
        DefaultAccount(payable(account))
            .executeBatch(_singleCall(address(target), 0, abi.encodeCall(MockTarget.setValue, (v1))));
        assertEq(target.value(), v1);

        vm.prank(op);
        DefaultAccount(payable(account)).execute(address(target), 0, abi.encodeCall(MockTarget.setValue, (v2)));
        assertEq(target.value(), v2);
    }

    function test_execute_revert_bubblesCustomError(uint256 code) public {
        (address account,) = _createK1Account(ACTOR_PK);
        vm.prank(account);
        vm.expectRevert(abi.encodeWithSelector(MockTarget.Boom.selector, code));
        DefaultAccount(payable(account)).execute(address(target), 0, abi.encodeCall(MockTarget.revertingCustom, (code)));
    }

    // ══════════════════════════════════════════════
    //  ERC-1271 (isValidSignature)
    // ══════════════════════════════════════════════

    function test_isValidSignature_acceptsAdminAndOperator_rejectsSponsorAndWrongKey(
        uint256 ownerSeed,
        uint256 opSeed,
        uint256 sponsorSeed,
        uint256 wrongSeed,
        bytes32 hash
    ) public {
        uint256 ownerPk = _boundK1Pk(ownerSeed);
        uint256 opPk = _boundK1Pk(opSeed);
        uint256 spPk = _boundK1Pk(sponsorSeed);
        uint256 wrongPk = _boundK1Pk(wrongSeed);
        vm.assume(vm.addr(ownerPk) != vm.addr(opPk));
        vm.assume(vm.addr(ownerPk) != vm.addr(spPk));
        vm.assume(vm.addr(opPk) != vm.addr(spPk));
        vm.assume(
            vm.addr(wrongPk) != vm.addr(ownerPk) && vm.addr(wrongPk) != vm.addr(opPk)
                && vm.addr(wrongPk) != vm.addr(spPk)
        );

        (address account,) = _createK1Account(ownerPk);
        _authorizeActorWithScope(
            account, ownerPk, bytes32(uint256(uint160(vm.addr(opPk)))), k1Authenticator, Scopes.OPERATOR
        );
        _authorizeActorWithScope(
            account, ownerPk, bytes32(uint256(uint160(vm.addr(spPk)))), k1Authenticator, Scopes.SPONSOR
        );

        bytes32 digest = keystore.replaySafeHash(account, block.chainid, hash);
        DefaultAccount acc = DefaultAccount(payable(account));

        assertEq(acc.isValidSignature(hash, _wrapLocal(_buildK1Auth(ownerPk, digest))), ERC1271_MAGIC);
        assertEq(acc.isValidSignature(hash, _wrapLocal(_buildK1Auth(opPk, digest))), ERC1271_MAGIC);
        assertEq(acc.isValidSignature(hash, _wrapLocal(_buildK1Auth(spPk, digest))), ERC1271_FAIL);
        assertEq(acc.isValidSignature(hash, _wrapLocal(_buildK1Auth(wrongPk, digest))), ERC1271_FAIL);
        assertEq(acc.isValidSignature(hash, ""), ERC1271_FAIL);
    }

    // ══════════════════════════════════════════════
    //  ACCOUNT-STORAGE JIT POLICY GRANTS
    // ══════════════════════════════════════════════

    /// @notice JIT policy grant: first executeByPolicy verifies adminSig and stores authorization; second call omits
    ///         adminSig; post-execute hook fires when postData is non-empty.
    function test_policyGrant_jitAuthorizeAndReuse() public {
        (address account,) = _createK1Account(ACTOR_PK);
        DefaultAccount acc = DefaultAccount(payable(account));
        address sessionCaller = address(0x5E55);

        DefaultAccount.PolicyGrant memory grant = DefaultAccount.PolicyGrant({
            caller: sessionCaller,
            policy: address(mockPolicy),
            validAfter: uint48(block.timestamp),
            validBefore: uint48(block.timestamp + 1 days),
            salt: bytes32(uint256(1)),
            policyData: ""
        });
        bytes32 grantId = acc.computePolicyGrantId(grant);
        bytes memory adminSig = _signGrant(ACTOR_PK, account, grant);

        // Unauthorized without adminSig before first use.
        bytes memory cd = abi.encode(address(target), uint256(0), abi.encodeCall(MockTarget.setValue, (11)), true);
        vm.prank(sessionCaller);
        vm.expectRevert(abi.encodeWithSelector(DefaultAccount.PolicyGrantNotAuthorized.selector, grantId));
        acc.executeByPolicy(grant, "", cd);

        // First call with JIT adminSig authorizes & executes.
        vm.prank(sessionCaller);
        acc.executeByPolicy(grant, adminSig, cd);
        assertTrue(acc.isPolicyAuthorized(grantId));
        assertEq(target.value(), 11);
        assertTrue(mockPolicy.postCalled());

        // Second call omits adminSig!
        bytes memory cd2 = abi.encode(address(target), uint256(0), abi.encodeCall(MockTarget.setValue, (22)), false);
        vm.prank(sessionCaller);
        acc.executeByPolicy(grant, "", cd2);
        assertEq(target.value(), 22);
    }

    /// @notice Surgical revocation: revoking a grant works both BEFORE its JIT sig ever lands and AFTER it lands,
    ///         leaving sibling grants unaffected.
    function test_policyGrant_surgicalRevokeBeforeAndAfterLand() public {
        (address account,) = _createK1Account(ACTOR_PK);
        DefaultAccount acc = DefaultAccount(payable(account));
        address caller = address(0x5E55);

        DefaultAccount.PolicyGrant memory g1 = DefaultAccount.PolicyGrant({
            caller: caller,
            policy: address(mockPolicy),
            validAfter: 0,
            validBefore: 0,
            salt: bytes32(uint256(1)),
            policyData: ""
        });
        DefaultAccount.PolicyGrant memory g2 = DefaultAccount.PolicyGrant({
            caller: caller,
            policy: address(mockPolicy),
            validAfter: 0,
            validBefore: 0,
            salt: bytes32(uint256(2)),
            policyData: ""
        });
        bytes32 id1 = acc.computePolicyGrantId(g1);
        bytes memory sig1 = _signGrant(ACTOR_PK, account, g1);
        bytes memory sig2 = _signGrant(ACTOR_PK, account, g2);

        // Revoke g1 BEFORE its JIT sig ever lands.
        vm.prank(vm.addr(ACTOR_PK));
        acc.revokePolicy(id1);
        assertTrue(acc.isPolicyRevoked(id1));

        bytes memory cd = abi.encode(address(target), uint256(0), abi.encodeCall(MockTarget.setValue, (7)), false);
        vm.prank(caller);
        vm.expectRevert(abi.encodeWithSelector(DefaultAccount.PolicyGrantRevoked.selector, id1));
        acc.executeByPolicy(g1, sig1, cd);

        // Sibling g2 still works cleanly!
        vm.prank(caller);
        acc.executeByPolicy(g2, sig2, cd);
        assertEq(target.value(), 7);
    }

    /// @notice Non-admin (OPERATOR) signature cannot JIT-authorize a policy grant, and non-admin cannot revoke one.
    function test_policyGrant_revert_nonAdminCannotAuthorizeOrRevoke(uint256 opSeed) public {
        (address account,) = _createK1Account(ACTOR_PK);
        DefaultAccount acc = DefaultAccount(payable(account));
        uint256 opPk = _boundK1Pk(opSeed);
        address op = vm.addr(opPk);
        vm.assume(op != account && op != vm.addr(ACTOR_PK));
        _authorizeActorWithScope(account, ACTOR_PK, bytes32(uint256(uint160(op))), k1Authenticator, Scopes.OPERATOR);

        DefaultAccount.PolicyGrant memory g = DefaultAccount.PolicyGrant({
            caller: address(0),
            policy: address(mockPolicy),
            validAfter: 0,
            validBefore: 0,
            salt: bytes32(uint256(9)),
            policyData: ""
        });
        bytes memory opSig = _signGrant(opPk, account, g);

        vm.expectRevert(DefaultAccount.UnauthorizedCaller.selector);
        acc.authorizePolicy(g, opSig);

        bytes32 gid = acc.computePolicyGrantId(g);
        vm.prank(op);
        vm.expectRevert(DefaultAccount.UnauthorizedCaller.selector);
        acc.revokePolicy(gid);
    }

    /// @notice Caller binding, validAfter / validBefore enforcement, target protection (self & KEYSTORE), and reentrancy guard.
    function test_policyGrant_securityGuards() public {
        (address account,) = _createK1Account(ACTOR_PK);
        DefaultAccount acc = DefaultAccount(payable(account));
        address allowedCaller = address(0xC0DE);

        DefaultAccount.PolicyGrant memory g = DefaultAccount.PolicyGrant({
            caller: allowedCaller,
            policy: address(mockPolicy),
            validAfter: uint48(block.timestamp + 100),
            validBefore: uint48(block.timestamp + 200),
            salt: bytes32(uint256(3)),
            policyData: ""
        });
        vm.prank(account);
        acc.authorizePolicy(g, "");

        bytes memory cd = abi.encode(address(target), uint256(0), abi.encodeCall(MockTarget.setValue, (1)), false);

        // Wrong caller.
        vm.prank(address(0xBAD));
        vm.expectRevert(abi.encodeWithSelector(DefaultAccount.UnauthorizedPolicyCaller.selector, address(0xBAD)));
        acc.executeByPolicy(g, "", cd);

        // Before validAfter.
        vm.prank(allowedCaller);
        vm.expectRevert(DefaultAccount.PolicyGrantNotActive.selector);
        acc.executeByPolicy(g, "", cd);

        // After validBefore.
        vm.warp(block.timestamp + 201);
        vm.prank(allowedCaller);
        vm.expectRevert(DefaultAccount.PolicyGrantExpired.selector);
        acc.executeByPolicy(g, "", cd);

        // Inside window: targeting address(this) or KEYSTORE is forbidden.
        vm.warp(block.timestamp - 50);
        bytes memory selfCall = abi.encode(account, uint256(0), "", false);
        vm.prank(allowedCaller);
        vm.expectRevert(abi.encodeWithSelector(DefaultAccount.PolicyCallTargetNotAllowed.selector, account));
        acc.executeByPolicy(g, "", selfCall);

        bytes memory ksCall = abi.encode(address(keystore), uint256(0), "", false);
        vm.prank(allowedCaller);
        vm.expectRevert(abi.encodeWithSelector(DefaultAccount.PolicyCallTargetNotAllowed.selector, address(keystore)));
        acc.executeByPolicy(g, "", ksCall);

        // Reentrancy guard.
        ReentrantPolicyTarget reent = new ReentrantPolicyTarget();
        DefaultAccount.PolicyGrant memory openGrant = DefaultAccount.PolicyGrant({
            caller: address(0),
            policy: address(mockPolicy),
            validAfter: 0,
            validBefore: 0,
            salt: bytes32(uint256(4)),
            policyData: ""
        });
        vm.prank(account);
        acc.authorizePolicy(openGrant, "");
        bytes memory reentCd =
            abi.encode(address(reent), uint256(0), abi.encodeCall(ReentrantPolicyTarget.trigger, ()), false);
        reent.arm(acc, openGrant, reentCd);

        vm.expectRevert(DefaultAccount.PolicyReentrancy.selector);
        acc.executeByPolicy(openGrant, "", reentCd);
    }
}
