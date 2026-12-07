// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Keystore} from "../../../src/Keystore.sol";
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

/// @dev Minimal mock policy used to test DefaultAccount's stateless Keystore-backed policy execution & guards.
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
        account.executeByPolicy(grant, callData);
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

    function _authorizePolicyGrant(
        address account,
        uint256 adminPk,
        address caller,
        DefaultAccount.PolicyGrant memory grant,
        uint48 expiry
    ) internal returns (bytes32 actorId) {
        actorId = DefaultAccount(payable(account)).computePolicyActorId(caller, grant);
        _authorizeActorWithExpiry(account, adminPk, actorId, keystore.POLICY_AUTHENTICATOR(), Scopes.POLICY, expiry);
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

    /// @notice A PAYER-only k1 actor is NOT operational and cannot drive executeBatch.
    function test_executeBatch_revert_sponsorOnlyCaller(uint256 actorSeed) public {
        (address account,) = _createK1Account(ACTOR_PK);
        address actor = vm.addr(_boundK1Pk(actorSeed));
        vm.assume(actor != account && actor != vm.addr(ACTOR_PK));

        _authorizeActorWithScope(account, ACTOR_PK, bytes32(uint256(uint160(actor))), k1Authenticator, Scopes.PAYER);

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

    function test_isValidSignature_acceptsOwnerAndOperator_rejectsPayerConfigAndWrongKey(
        uint256 ownerSeed,
        uint256 opSeed,
        uint256 sponsorSeed,
        uint256 configKeySeed,
        uint256 wrongSeed,
        bytes32 hash
    ) public {
        uint256 ownerPk = _boundK1Pk(ownerSeed);
        uint256 opPk = _boundK1Pk(opSeed);
        uint256 spPk = _boundK1Pk(sponsorSeed);
        uint256 polPk = _boundK1Pk(configKeySeed);
        uint256 wrongPk = _boundK1Pk(wrongSeed);
        vm.assume(vm.addr(ownerPk) != vm.addr(opPk));
        vm.assume(vm.addr(ownerPk) != vm.addr(spPk));
        vm.assume(vm.addr(ownerPk) != vm.addr(polPk));
        vm.assume(vm.addr(opPk) != vm.addr(spPk));
        vm.assume(vm.addr(opPk) != vm.addr(polPk));
        vm.assume(vm.addr(spPk) != vm.addr(polPk));
        vm.assume(
            vm.addr(wrongPk) != vm.addr(ownerPk) && vm.addr(wrongPk) != vm.addr(opPk)
                && vm.addr(wrongPk) != vm.addr(spPk) && vm.addr(wrongPk) != vm.addr(polPk)
        );

        (address account,) = _createK1Account(ownerPk);
        _authorizeActorWithScope(
            account, ownerPk, bytes32(uint256(uint160(vm.addr(opPk)))), k1Authenticator, Scopes.OPERATOR
        );
        _authorizeActorWithScope(
            account, ownerPk, bytes32(uint256(uint160(vm.addr(spPk)))), k1Authenticator, Scopes.PAYER
        );
        _authorizeActorWithScope(
            account, ownerPk, bytes32(uint256(uint160(vm.addr(polPk)))), k1Authenticator, Scopes.CONFIG
        );

        bytes32 digest = keystore.replaySafeHash(account, block.chainid, hash);
        DefaultAccount acc = DefaultAccount(payable(account));

        assertEq(acc.isValidSignature(hash, _wrapLocal(_buildK1Auth(ownerPk, digest))), ERC1271_MAGIC);
        assertEq(acc.isValidSignature(hash, _wrapLocal(_buildK1Auth(opPk, digest))), ERC1271_MAGIC);
        assertEq(acc.isValidSignature(hash, _wrapLocal(_buildK1Auth(spPk, digest))), ERC1271_FAIL);
        assertEq(acc.isValidSignature(hash, _wrapLocal(_buildK1Auth(polPk, digest))), ERC1271_FAIL);
        assertEq(acc.isValidSignature(hash, _wrapLocal(_buildK1Auth(wrongPk, digest))), ERC1271_FAIL);
        assertEq(acc.isValidSignature(hash, ""), ERC1271_FAIL);
    }

    // ══════════════════════════════════════════════
    //  KEYSTORE-BACKED STATELESS POLICY EXECUTION
    // ══════════════════════════════════════════════

    /// @notice Lazy `0x03`-style relayed batch from `sessionCaller` authorizes the policy actor in Keystore,
    ///         followed by zero-signature `executeByPolicy` calls and zero persistent storage on `account`.
    function test_policyGrant_relayedKeystoreAuthorizeAndStatelessExecute() public {
        (address account,) = _createK1Account(ACTOR_PK);
        DefaultAccount acc = DefaultAccount(payable(account));
        address sessionCaller = address(0x5E55);

        DefaultAccount.PolicyGrant memory grant =
            DefaultAccount.PolicyGrant({policy: address(mockPolicy), salt: bytes32(uint256(1)), policyData: ""});
        bytes32 actorId = acc.computePolicyActorId(sessionCaller, grant);

        // Unauthorized before Keystore batch lands.
        bytes memory cd = abi.encode(address(target), uint256(0), abi.encodeCall(MockTarget.setValue, (11)), true);
        vm.prank(sessionCaller);
        vm.expectRevert(abi.encodeWithSelector(DefaultAccount.PolicyGrantNotAuthorized.selector, actorId));
        acc.executeByPolicy(grant, cd);

        // Relayed SignedAccountChanges (simulating `0x03` targeting `account` submitted by `sessionCaller`).
        Keystore.SignedAccountChanges memory batch = _localBatch(
            ACTOR_PK,
            account,
            _one(
                _authorizeUpdate(
                    actorId, keystore.POLICY_AUTHENTICATOR(), Scopes.POLICY, uint48(block.timestamp + 1 days)
                )
            )
        );
        vm.record();
        vm.prank(sessionCaller);
        keystore.applySignedAccountChanges(account, batch);
        assertTrue(acc.isPolicyAuthorized(sessionCaller, grant));

        // Execute with zero signatures in calldata and zero account storage writes!
        vm.prank(sessionCaller);
        acc.executeByPolicy(grant, cd);
        (, bytes32[] memory accountWrites) = vm.accesses(account);
        assertEq(accountWrites.length, 0);
        assertEq(target.value(), 11);
        assertTrue(mockPolicy.postCalled());

        // Subsequent call reuses live Keystore entry with no account_changes.
        bytes memory cd2 = abi.encode(address(target), uint256(0), abi.encodeCall(MockTarget.setValue, (22)), false);
        vm.prank(sessionCaller);
        acc.executeByPolicy(grant, cd2);
        assertEq(target.value(), 22);
    }

    /// @notice Surgical Keystore `delete` revocation clears the actor slot to zero with no tombstones and leaves
    ///         sibling grants on the same caller intact.
    function test_policyGrant_surgicalDeleteRevokeAndSiblingIsolation() public {
        (address account,) = _createK1Account(ACTOR_PK);
        DefaultAccount acc = DefaultAccount(payable(account));
        address caller = address(0x5E55);

        DefaultAccount.PolicyGrant memory g1 =
            DefaultAccount.PolicyGrant({policy: address(mockPolicy), salt: bytes32(uint256(1)), policyData: ""});
        DefaultAccount.PolicyGrant memory g2 =
            DefaultAccount.PolicyGrant({policy: address(mockPolicy), salt: bytes32(uint256(2)), policyData: ""});
        bytes32 id1 = _authorizePolicyGrant(account, ACTOR_PK, caller, g1, 0);
        _authorizePolicyGrant(account, ACTOR_PK, caller, g2, 0);

        // Revoke g1 in Keystore (`delete _actors[id1][account]`).
        _revokeActor(account, ACTOR_PK, id1);
        assertFalse(acc.isPolicyAuthorized(caller, g1));
        assertEq(
            vm.load(address(keystore), keccak256(abi.encode(account, keccak256(abi.encode(id1, uint256(0)))))),
            bytes32(0)
        );

        bytes memory cd = abi.encode(address(target), uint256(0), abi.encodeCall(MockTarget.setValue, (7)), false);
        vm.prank(caller);
        vm.expectRevert(abi.encodeWithSelector(DefaultAccount.PolicyGrantNotAuthorized.selector, id1));
        acc.executeByPolicy(g1, cd);

        // Sibling g2 still executes cleanly.
        vm.prank(caller);
        acc.executeByPolicy(g2, cd);
        assertEq(target.value(), 7);
    }

    /// @notice A non-policy actor at the grant's actorId is rejected by `executeByPolicy`, and mismatched
    ///         policy authenticator / scope pairs cannot be written at all.
    function test_policyGrant_revert_wrongAuthenticatorOrScope() public {
        (address account,) = _createK1Account(ACTOR_PK);
        DefaultAccount acc = DefaultAccount(payable(account));
        address caller = address(0x5E55);

        DefaultAccount.PolicyGrant memory g =
            DefaultAccount.PolicyGrant({policy: address(mockPolicy), salt: bytes32(uint256(9)), policyData: ""});
        bytes32 actorId = acc.computePolicyActorId(caller, g);
        bytes memory cd = abi.encode(address(target), uint256(0), abi.encodeCall(MockTarget.setValue, (1)), false);

        // Wrong authenticator (K1 OPERATOR instead of a POLICY_AUTHENTICATOR record).
        _authorizeActorWithScope(account, ACTOR_PK, actorId, k1Authenticator, Scopes.OPERATOR);
        assertFalse(acc.isPolicyAuthorized(caller, g));
        vm.prank(caller);
        vm.expectRevert(abi.encodeWithSelector(DefaultAccount.PolicyGrantNotAuthorized.selector, actorId));
        acc.executeByPolicy(g, cd);

        // POLICY scope under a non-policy authenticator, and a non-POLICY scope under POLICY_AUTHENTICATOR, are
        // rejected at write time.
        Keystore.SignedAccountChanges memory s =
            _localBatch(ACTOR_PK, account, _one(_authorizeUpdate(actorId, k1Authenticator, Scopes.POLICY, 0)));
        vm.expectRevert(Keystore.InvalidScope.selector);
        keystore.applySignedAccountChanges(account, s);

        s = _localBatch(
            ACTOR_PK, account, _one(_authorizeUpdate(actorId, keystore.POLICY_AUTHENTICATOR(), Scopes.PAYER, 0))
        );
        vm.expectRevert(Keystore.InvalidScope.selector);
        keystore.applySignedAccountChanges(account, s);
    }

    /// @notice `msg.sender` caller binding, Keystore expiry, target protection (self & KEYSTORE), and reentrancy guard.
    function test_policyGrant_securityGuards() public {
        (address account,) = _createK1Account(ACTOR_PK);
        DefaultAccount acc = DefaultAccount(payable(account));
        address allowedCaller = address(0xC0DE);

        DefaultAccount.PolicyGrant memory g =
            DefaultAccount.PolicyGrant({policy: address(mockPolicy), salt: bytes32(uint256(3)), policyData: ""});
        bytes32 actorId = _authorizePolicyGrant(account, ACTOR_PK, allowedCaller, g, uint48(block.timestamp + 200));

        bytes memory cd = abi.encode(address(target), uint256(0), abi.encodeCall(MockTarget.setValue, (1)), false);

        // Wrong caller (`msg.sender != allowedCaller` hashes to an unauthorized actorId).
        bytes32 badCallerActorId = acc.computePolicyActorId(address(0xBAD), g);
        assertFalse(acc.isPolicyAuthorized(address(0xBAD), g));
        vm.prank(address(0xBAD));
        vm.expectRevert(abi.encodeWithSelector(DefaultAccount.PolicyGrantNotAuthorized.selector, badCallerActorId));
        acc.executeByPolicy(g, cd);

        // Inside window: targeting address(this) or KEYSTORE is forbidden.
        bytes memory selfCall = abi.encode(account, uint256(0), "", false);
        vm.prank(allowedCaller);
        vm.expectRevert(abi.encodeWithSelector(DefaultAccount.PolicyCallTargetNotAllowed.selector, account));
        acc.executeByPolicy(g, selfCall);

        bytes memory ksCall = abi.encode(address(keystore), uint256(0), "", false);
        vm.prank(allowedCaller);
        vm.expectRevert(abi.encodeWithSelector(DefaultAccount.PolicyCallTargetNotAllowed.selector, address(keystore)));
        acc.executeByPolicy(g, ksCall);

        // After Keystore expiry (`getActorConfig` zeroes expired actors).
        vm.warp(block.timestamp + 201);
        assertFalse(acc.isPolicyAuthorized(allowedCaller, g));
        vm.prank(allowedCaller);
        vm.expectRevert(abi.encodeWithSelector(DefaultAccount.PolicyGrantNotAuthorized.selector, actorId));
        acc.executeByPolicy(g, cd);

        // Reentrancy guard (even when the re-entering contract itself holds a live grant).
        ReentrantPolicyTarget reent = new ReentrantPolicyTarget();
        DefaultAccount.PolicyGrant memory reentGrant =
            DefaultAccount.PolicyGrant({policy: address(mockPolicy), salt: bytes32(uint256(4)), policyData: ""});
        _authorizePolicyGrant(account, ACTOR_PK, allowedCaller, reentGrant, 0);
        _authorizePolicyGrant(account, ACTOR_PK, address(reent), reentGrant, 0);
        bytes memory reentCd =
            abi.encode(address(reent), uint256(0), abi.encodeCall(ReentrantPolicyTarget.trigger, ()), false);
        reent.arm(acc, reentGrant, reentCd);

        vm.prank(allowedCaller);
        vm.expectRevert(DefaultAccount.PolicyReentrancy.selector);
        acc.executeByPolicy(reentGrant, reentCd);
    }
}
