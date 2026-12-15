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

/// @dev Minimal mock policy used to test DefaultAccount's policy grant execution & guards.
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
    //  POLICY GRANTS
    // ══════════════════════════════════════════════

    function _grant(uint256 salt) internal view returns (DefaultAccount.PolicyGrant memory) {
        return DefaultAccount.PolicyGrant({policy: address(mockPolicy), salt: bytes32(salt), policyData: ""});
    }

    /// @notice The grant is one zero-scope Keystore actor (`authenticator = policy`); the caller then executes it
    ///         from its own transaction with zero signatures in calldata and zero storage writes per use.
    function test_policyGrant_installAsKeystoreActorAndExecute() public {
        (address account,) = _createK1Account(ACTOR_PK);
        DefaultAccount acc = DefaultAccount(payable(account));
        address sessionCaller = address(0x5E55);
        DefaultAccount.PolicyGrant memory grant = _grant(1);
        bytes32 grantId = acc.computeGrantId(sessionCaller, grant);

        bytes memory cd = abi.encode(address(target), uint256(0), abi.encodeCall(MockTarget.setValue, (11)), true);
        vm.prank(sessionCaller);
        vm.expectRevert(abi.encodeWithSelector(DefaultAccount.PolicyGrantNotAuthorized.selector, grantId));
        acc.executeByPolicy(grant, cd);

        uint48 expiry = uint48(block.timestamp + 1 days);
        assertEq(_installGrant(account, sessionCaller, grant, expiry), grantId);
        assertEq(vm.load(address(keystore), _actorSlot(grantId, account)), _actorWord(address(mockPolicy), expiry, 0));
        assertTrue(acc.isPolicyAuthorized(sessionCaller, grant));

        vm.record();
        vm.prank(sessionCaller);
        acc.executeByPolicy(grant, cd);
        (, bytes32[] memory accountWrites) = vm.accesses(account);
        (, bytes32[] memory keystoreWrites) = vm.accesses(address(keystore));
        assertEq(accountWrites.length, 0);
        assertEq(keystoreWrites.length, 0);
        assertEq(target.value(), 11);
        assertTrue(mockPolicy.postCalled());
        assertEq(mockPolicy.lastGrantId(), grantId);

        bytes memory cd2 = abi.encode(address(target), uint256(0), abi.encodeCall(MockTarget.setValue, (22)), false);
        vm.prank(sessionCaller);
        acc.executeByPolicy(grant, cd2);
        assertEq(target.value(), 22);
    }

    /// @notice Installing a grant is a Keystore account change, so it requires `CONFIG`: an `OPERATOR`- or
    ///         `PAYER`-only key cannot install one, while a `CONFIG`-only key can install and revoke it.
    function test_policyGrant_installRequiresConfig(uint256 opSeed, uint256 payerSeed, uint256 configSeed) public {
        (address account,) = _createK1Account(ACTOR_PK);
        DefaultAccount acc = DefaultAccount(payable(account));
        uint256 opPk = _boundK1Pk(opSeed);
        uint256 payerPk = _boundK1Pk(payerSeed);
        uint256 configPk = _boundK1Pk(configSeed);
        vm.assume(opPk != payerPk && opPk != configPk && payerPk != configPk);
        vm.assume(opPk != ACTOR_PK && payerPk != ACTOR_PK && configPk != ACTOR_PK);

        _authorizeActorWithScope(
            account, ACTOR_PK, bytes32(uint256(uint160(vm.addr(opPk)))), k1Authenticator, Scopes.OPERATOR
        );
        _authorizeActorWithScope(
            account, ACTOR_PK, bytes32(uint256(uint160(vm.addr(payerPk)))), k1Authenticator, Scopes.PAYER
        );
        _authorizeActorWithScope(
            account, ACTOR_PK, bytes32(uint256(uint160(vm.addr(configPk)))), k1Authenticator, Scopes.CONFIG
        );

        address caller = address(0x5E55);
        DefaultAccount.PolicyGrant memory grant = _grant(1);
        Keystore.ActorUpdate memory u = acc.grantActorUpdate(caller, grant, 0);

        uint256[2] memory rejected = [opPk, payerPk];
        for (uint256 i; i < rejected.length; i++) {
            Keystore.SignedAccountChanges memory s = _localBatch(rejected[i], account, _one(u));
            vm.expectRevert(Keystore.UnauthorizedAccountChange.selector);
            keystore.applySignedAccountChanges(account, s);
        }

        _applyLocal(configPk, account, _one(u));
        assertTrue(acc.isPolicyAuthorized(caller, grant));

        _revokeActor(account, configPk, u.actorId);
        assertFalse(acc.isPolicyAuthorized(caller, grant));
    }

    /// @notice A grant actor carries scope 0x00: it cannot drive {execute} or satisfy ERC-1271, even for its caller.
    function test_policyGrant_grantsNoKeyCapability() public {
        (address account,) = _createK1Account(ACTOR_PK);
        DefaultAccount acc = DefaultAccount(payable(account));
        address caller = address(0x5E55);
        bytes32 grantId = _installGrant(account, caller, _grant(1), 0);

        assertEq(keystore.getActorConfig(account, grantId).scope, 0);
        assertFalse(acc.isAuthorizedCaller(caller));
        vm.prank(caller);
        vm.expectRevert(DefaultAccount.UnauthorizedCaller.selector);
        acc.execute(address(target), 0, abi.encodeCall(MockTarget.setValue, (1)));
    }

    /// @notice Revocation deletes the record to zero with no tombstone and leaves sibling grants intact.
    function test_policyGrant_revokeAndSiblingIsolation() public {
        (address account,) = _createK1Account(ACTOR_PK);
        DefaultAccount acc = DefaultAccount(payable(account));
        address caller = address(0x5E55);

        DefaultAccount.PolicyGrant memory g1 = _grant(1);
        DefaultAccount.PolicyGrant memory g2 = _grant(2);
        bytes32 id1 = _installGrant(account, caller, g1, 0);
        _installGrant(account, caller, g2, 0);

        _revokeActor(account, ACTOR_PK, id1);
        assertFalse(acc.isPolicyAuthorized(caller, g1));
        assertEq(vm.load(address(keystore), _actorSlot(id1, account)), bytes32(0));

        bytes memory cd = abi.encode(address(target), uint256(0), abi.encodeCall(MockTarget.setValue, (7)), false);
        vm.prank(caller);
        vm.expectRevert(abi.encodeWithSelector(DefaultAccount.PolicyGrantNotAuthorized.selector, id1));
        acc.executeByPolicy(g1, cd);

        vm.prank(caller);
        acc.executeByPolicy(g2, cd);
        assertEq(target.value(), 7);
    }

    /// @notice An expired grant stays in its Keystore slot (dead on read, reclaimable by pruning) until renewed,
    ///         and renewing with the same parameters overwrites that same slot.
    function test_policyGrant_renewalOverwritesSameSlot() public {
        (address account,) = _createK1Account(ACTOR_PK);
        DefaultAccount acc = DefaultAccount(payable(account));
        address caller = address(0x5E55);
        DefaultAccount.PolicyGrant memory g = _grant(1);

        uint48 expiry = uint48(block.timestamp + 100);
        bytes32 grantId = _installGrant(account, caller, g, expiry);
        bytes32 slot = _actorSlot(grantId, account);
        vm.warp(expiry + 1);
        assertFalse(acc.isPolicyAuthorized(caller, g));
        assertTrue(vm.load(address(keystore), slot) != bytes32(0));

        _installGrant(account, caller, g, expiry + 101);
        assertEq(vm.load(address(keystore), slot), _actorWord(address(mockPolicy), expiry + 101, 0));
        assertTrue(acc.isPolicyAuthorized(caller, g));
    }

    /// @notice A Keystore actor at the grant's id under a different authenticator does not authorize the grant.
    function test_policyGrant_keystoreActorDoesNotAuthorize() public {
        (address account,) = _createK1Account(ACTOR_PK);
        DefaultAccount acc = DefaultAccount(payable(account));
        address caller = address(0x5E55);
        DefaultAccount.PolicyGrant memory g = _grant(9);
        bytes32 grantId = acc.computeGrantId(caller, g);

        _authorizeActorWithScope(account, ACTOR_PK, grantId, k1Authenticator, Scopes.OPERATOR);
        assertFalse(acc.isPolicyAuthorized(caller, g));

        bytes memory cd = abi.encode(address(target), uint256(0), abi.encodeCall(MockTarget.setValue, (1)), false);
        vm.prank(caller);
        vm.expectRevert(abi.encodeWithSelector(DefaultAccount.PolicyGrantNotAuthorized.selector, grantId));
        acc.executeByPolicy(g, cd);
    }

    /// @notice `msg.sender` caller binding, grant expiry, target protection (self & KEYSTORE), and reentrancy guard.
    function test_policyGrant_securityGuards() public {
        (address account,) = _createK1Account(ACTOR_PK);
        DefaultAccount acc = DefaultAccount(payable(account));
        address allowedCaller = address(0xC0DE);

        DefaultAccount.PolicyGrant memory g = _grant(3);
        bytes32 grantId = _installGrant(account, allowedCaller, g, uint48(block.timestamp + 200));

        bytes memory cd = abi.encode(address(target), uint256(0), abi.encodeCall(MockTarget.setValue, (1)), false);

        // Wrong caller hashes to an uninstalled grantId.
        bytes32 badCallerGrantId = acc.computeGrantId(address(0xBAD), g);
        assertFalse(acc.isPolicyAuthorized(address(0xBAD), g));
        vm.prank(address(0xBAD));
        vm.expectRevert(abi.encodeWithSelector(DefaultAccount.PolicyGrantNotAuthorized.selector, badCallerGrantId));
        acc.executeByPolicy(g, cd);

        // A zero policy address never matches a live record.
        DefaultAccount.PolicyGrant memory noPolicy = _grant(3);
        noPolicy.policy = address(0);
        vm.prank(allowedCaller);
        vm.expectRevert(DefaultAccount.InvalidPolicy.selector);
        acc.executeByPolicy(noPolicy, cd);

        // Policy-generated calls cannot target address(this) or KEYSTORE.
        bytes memory selfCall =
            abi.encode(account, uint256(0), abi.encodeCall(DefaultAccount.execute, (address(target), 0, "")), false);
        vm.prank(allowedCaller);
        vm.expectRevert(abi.encodeWithSelector(DefaultAccount.PolicyCallTargetNotAllowed.selector, account));
        acc.executeByPolicy(g, selfCall);

        bytes memory ksCall = abi.encode(address(keystore), uint256(0), "", false);
        vm.prank(allowedCaller);
        vm.expectRevert(abi.encodeWithSelector(DefaultAccount.PolicyCallTargetNotAllowed.selector, address(keystore)));
        acc.executeByPolicy(g, ksCall);

        // Live at expiry, dead after.
        vm.warp(block.timestamp + 200);
        vm.prank(allowedCaller);
        acc.executeByPolicy(g, cd);
        vm.warp(block.timestamp + 1);
        assertFalse(acc.isPolicyAuthorized(allowedCaller, g));
        vm.prank(allowedCaller);
        vm.expectRevert(abi.encodeWithSelector(DefaultAccount.PolicyGrantNotAuthorized.selector, grantId));
        acc.executeByPolicy(g, cd);

        // Reentrancy guard (even when the re-entering contract itself holds a live grant).
        ReentrantPolicyTarget reent = new ReentrantPolicyTarget();
        DefaultAccount.PolicyGrant memory reentGrant = _grant(4);
        _installGrant(account, allowedCaller, reentGrant, 0);
        _installGrant(account, address(reent), reentGrant, 0);
        bytes memory reentCd =
            abi.encode(address(reent), uint256(0), abi.encodeCall(ReentrantPolicyTarget.trigger, ()), false);
        reent.arm(acc, reentGrant, reentCd);

        vm.prank(allowedCaller);
        vm.expectRevert(DefaultAccount.PolicyReentrancy.selector);
        acc.executeByPolicy(reentGrant, reentCd);
    }
}
