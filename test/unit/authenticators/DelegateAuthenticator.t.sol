// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Keystore} from "../../../src/Keystore.sol";
import {DelegateAuthenticator} from "../../../src/authenticators/DelegateAuthenticator.sol";
import {ThresholdAuthenticator} from "../../../src/authenticators/ThresholdAuthenticator.sol";
import {ActorId} from "../../../src/libraries/ActorId.sol";
import {Scopes} from "../../../src/libraries/Scopes.sol";
import {KeystoreTest} from "../../lib/KeystoreTest.sol";

/// @notice Unit tests for 2-class 1-hop {DelegateAuthenticator}:
///         - Nested ADMIN on delegate B => returns `ActorId.fromAddress(B)`
///         - Nested non-admin OPERATOR on delegate B => returns `operatorActorId(B)`
///         - Nested SPONSOR-only, expired nested actor, or recursive delegation => reverts
contract DelegateAuthenticatorTest is KeystoreTest {
    function setUp() public override {
        super.setUp();
        vm.warp(1_000_000);
    }

    function test_authenticate_revert_dataTooShort(bytes32 hash, uint256 lenSeed) public {
        uint256 len = bound(lenSeed, 0, 39);
        vm.expectRevert(DelegateAuthenticator.InvalidDataLength.selector);
        delegateAuthenticator.authenticate(hash, new bytes(len));
    }

    function test_authenticate_revert_recursiveDelegation(address delegate, bytes32 hash, bytes calldata tail) public {
        bytes memory data = abi.encodePacked(delegate, address(delegateAuthenticator), tail);
        vm.expectRevert(DelegateAuthenticator.RecursiveDelegation.selector);
        delegateAuthenticator.authenticate(hash, data);
    }

    function test_authenticate_revert_invalidNestedSignature(uint256 ownerSeed, uint256 wrongSeed, bytes32 hash)
        public
    {
        uint256 ownerPk = _boundK1Pk(ownerSeed);
        uint256 wrongPk = _boundK1Pk(wrongSeed);
        vm.assume(vm.addr(ownerPk) != vm.addr(wrongPk));

        (address delegateAccount,) = _createK1Account(ownerPk);
        bytes memory data = abi.encodePacked(delegateAccount, _buildK1Auth(wrongPk, hash));

        vm.expectRevert(DelegateAuthenticator.InvalidNestedSignature.selector);
        delegateAuthenticator.authenticate(hash, data);
    }

    /// @notice SPONSOR-only nested actor on B is rejected.
    function test_authenticate_revert_sponsorOnlyCannotDelegate(uint256 ownerSeed, uint256 spSeed, bytes32 hash)
        public
    {
        uint256 ownerPk = _boundK1Pk(ownerSeed);
        uint256 spPk = _boundK1Pk(spSeed);
        vm.assume(vm.addr(ownerPk) != vm.addr(spPk));

        (address delegateAccount,) = _createK1Account(ownerPk);
        _authorizeActorWithScope(
            delegateAccount, ownerPk, bytes32(uint256(uint160(vm.addr(spPk)))), k1Authenticator, Scopes.SPONSOR
        );

        bytes memory data = abi.encodePacked(delegateAccount, _buildK1Auth(spPk, hash));
        vm.expectRevert(DelegateAuthenticator.InvalidNestedSignature.selector);
        delegateAuthenticator.authenticate(hash, data);
    }

    /// @notice Expired nested OPERATOR actor on B is rejected (DelegateAuthenticator explicitly enforces expiry).
    function test_authenticate_revert_expiredNestedOperator(uint256 ownerSeed, uint256 opSeed, bytes32 hash) public {
        uint256 ownerPk = _boundK1Pk(ownerSeed);
        uint256 opPk = _boundK1Pk(opSeed);
        vm.assume(vm.addr(ownerPk) != vm.addr(opPk));

        (address delegateAccount,) = _createK1Account(ownerPk);
        uint48 exp = uint48(block.timestamp + 100);
        _authorizeActorWithExpiry(
            delegateAccount, ownerPk, bytes32(uint256(uint160(vm.addr(opPk)))), k1Authenticator, Scopes.OPERATOR, exp
        );

        // Live before expiry -> returns operatorActorId(delegateAccount).
        bytes memory data = abi.encodePacked(delegateAccount, _buildK1Auth(opPk, hash));
        assertEq(delegateAuthenticator.authenticate(hash, data), delegateAuthenticator.operatorActorId(delegateAccount));

        // Expired after expiry -> reverts InvalidNestedSignature.
        vm.warp(uint256(exp) + 1);
        vm.expectRevert(DelegateAuthenticator.InvalidNestedSignature.selector);
        delegateAuthenticator.authenticate(hash, data);
    }

    /// @notice 2-class isolation: ADMIN on B resolves to `ActorId.fromAddress(B)` while OPERATOR on B resolves to
    ///         `operatorActorId(B)`. Account A can grant B's ADMIN admin scope and B's OPERATOR only operator scope,
    ///         with zero privilege escalation!
    function test_authenticate_twoClassDelegationEndToEnd(uint256 bOwnerSeed, uint256 bOpSeed, bytes32 hash) public {
        uint256 bOwnerPk = _boundK1Pk(bOwnerSeed);
        uint256 bOpPk = _boundK1Pk(bOpSeed);
        vm.assume(vm.addr(bOwnerPk) != vm.addr(bOpPk));

        (address accountB,) = _createK1Account(bOwnerPk);
        _authorizeActorWithScope(
            accountB, bOwnerPk, bytes32(uint256(uint160(vm.addr(bOpPk)))), k1Authenticator, Scopes.OPERATOR
        );

        // Account A authorizes B's ADMIN class as ADMIN and B's OPERATOR class as OPERATOR.
        uint256 aOwnerPk = 0xAA01;
        (address accountA,) = _createK1Account(aOwnerPk);
        _authorizeActorWithScope(
            accountA, aOwnerPk, ActorId.fromAddress(accountB), address(delegateAuthenticator), Scopes.ADMIN
        );
        _authorizeActorWithScope(
            accountA,
            aOwnerPk,
            delegateAuthenticator.operatorActorId(accountB),
            address(delegateAuthenticator),
            Scopes.OPERATOR
        );

        // B's admin authenticates on A with ADMIN scope.
        bytes memory adminAuth =
            abi.encodePacked(address(delegateAuthenticator), accountB, _buildK1Auth(bOwnerPk, hash));
        (bytes32 id1, uint8 s1,) = keystore.authenticateActor(accountA, hash, adminAuth);
        assertEq(id1, ActorId.fromAddress(accountB));
        assertEq(s1, Scopes.ADMIN);

        // B's operator authenticates on A with OPERATOR scope (cannot escalate to ADMIN!).
        bytes memory opAuth = abi.encodePacked(address(delegateAuthenticator), accountB, _buildK1Auth(bOpPk, hash));
        (bytes32 id2, uint8 s2,) = keystore.authenticateActor(accountA, hash, opAuth);
        assertEq(id2, delegateAuthenticator.operatorActorId(accountB));
        assertEq(s2, Scopes.OPERATOR);
    }

    /// @notice Composition: Delegate -> Threshold works cleanly (1-hop delegation to a multisig treasury B).
    function test_authenticate_delegateToThresholdComposition(bytes32 hash) public {
        uint256 pk1 = 0x1111;
        uint256 pk2 = 0x2222;
        address s1 = vm.addr(pk1);
        address s2 = vm.addr(pk2);
        bytes32 id1 = ActorId.fromAddress(s1);
        bytes32 id2 = ActorId.fromAddress(s2);

        ThresholdAuthenticator.Owner[] memory owners = new ThresholdAuthenticator.Owner[](2);
        if (id1 < id2) {
            owners[0] = ThresholdAuthenticator.Owner({actorId: id1, authenticator: k1Authenticator, weight: 1});
            owners[1] = ThresholdAuthenticator.Owner({actorId: id2, authenticator: k1Authenticator, weight: 1});
        } else {
            owners[0] = ThresholdAuthenticator.Owner({actorId: id2, authenticator: k1Authenticator, weight: 1});
            owners[1] = ThresholdAuthenticator.Owner({actorId: id1, authenticator: k1Authenticator, weight: 1});
            (pk1, pk2) = (pk2, pk1);
        }

        ThresholdAuthenticator.Config memory cfg =
            ThresholdAuthenticator.Config({salt: bytes32(0), version: 0, threshold: 2, owners: owners});
        bytes32 cfgId = thresholdAuthenticator.computeConfigHash(cfg);

        // Account B has the 2-of-2 ThresholdAuthenticator as ADMIN.
        Keystore.InitialActor[] memory bActors = new Keystore.InitialActor[](1);
        bActors[0] = Keystore.InitialActor({
            actorId: cfgId, authenticator: address(thresholdAuthenticator), scope: Scopes.ADMIN
        });
        address accountB = factory.createAccount(bytes32("treasuryB"), defaultAccountImplementation, bActors);

        // Build Threshold proof over `hash` for accountB.
        bytes32 approvalDigest = thresholdAuthenticator.approvalDigest(hash, cfgId);
        ThresholdAuthenticator.Approval[] memory approvals = new ThresholdAuthenticator.Approval[](2);
        approvals[0] = ThresholdAuthenticator.Approval({ownerIndex: 0, signature: _signDigest(pk1, approvalDigest)});
        approvals[1] = ThresholdAuthenticator.Approval({ownerIndex: 1, signature: _signDigest(pk2, approvalDigest)});
        bytes memory thresholdAuth = abi.encodePacked(address(thresholdAuthenticator), abi.encode(cfg, approvals));

        // DelegateAuthenticator resolves accountB via its Threshold admin!
        bytes memory data = abi.encodePacked(accountB, thresholdAuth);
        assertEq(delegateAuthenticator.authenticate(hash, data), ActorId.fromAddress(accountB));
    }
}
