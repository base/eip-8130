// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Keystore} from "../../../src/Keystore.sol";
import {DelegateAuthenticator} from "../../../src/authenticators/DelegateAuthenticator.sol";
import {ThresholdAuthenticator} from "../../../src/authenticators/ThresholdAuthenticator.sol";
import {ActorId} from "../../../src/libraries/ActorId.sol";
import {Scopes} from "../../../src/libraries/Scopes.sol";
import {KeystoreTest} from "../../lib/KeystoreTest.sol";

/// @notice Unit tests for capability-masked 1-hop {DelegateAuthenticator}:
///         - Nested signer holding every capability in `mask` on delegate B => returns `delegateActorId(B, mask)`
///         - Zero mask, nested signer missing a capability in `mask`, expired nested actor, or recursive
///           delegation => reverts
contract DelegateAuthenticatorTest is KeystoreTest {
    function setUp() public override {
        super.setUp();
        vm.warp(1_000_000);
    }

    function _data(address delegate, uint8 mask, bytes memory nestedAuth) internal pure returns (bytes memory) {
        return abi.encodePacked(delegate, mask, nestedAuth);
    }

    function test_authenticate_revert_dataTooShort(bytes32 hash, uint256 lenSeed) public {
        uint256 len = bound(lenSeed, 0, 40);
        vm.expectRevert(DelegateAuthenticator.InvalidDataLength.selector);
        delegateAuthenticator.authenticate(hash, new bytes(len));
    }

    function test_authenticate_revert_zeroMask(address delegate, bytes32 hash, bytes calldata tail) public {
        bytes memory data = _data(delegate, 0, abi.encodePacked(k1Authenticator, tail));
        vm.expectRevert(DelegateAuthenticator.InvalidMask.selector);
        delegateAuthenticator.authenticate(hash, data);
    }

    function test_authenticate_revert_recursiveDelegation(address delegate, bytes32 hash, bytes calldata tail) public {
        bytes memory data = _data(delegate, Scopes.OPERATOR, abi.encodePacked(address(delegateAuthenticator), tail));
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
        bytes memory data = _data(delegateAccount, Scopes.OPERATOR, _buildK1Auth(wrongPk, hash));

        vm.expectRevert(DelegateAuthenticator.InvalidNestedSignature.selector);
        delegateAuthenticator.authenticate(hash, data);
    }

    /// @notice A PAYER-only nested actor on B does not satisfy an OPERATOR mask.
    function test_authenticate_revert_nestedScopeMissingMaskBit(uint256 ownerSeed, uint256 spSeed, bytes32 hash)
        public
    {
        uint256 ownerPk = _boundK1Pk(ownerSeed);
        uint256 spPk = _boundK1Pk(spSeed);
        vm.assume(vm.addr(ownerPk) != vm.addr(spPk));

        (address delegateAccount,) = _createK1Account(ownerPk);
        _authorizeActorWithScope(
            delegateAccount, ownerPk, bytes32(uint256(uint160(vm.addr(spPk)))), k1Authenticator, Scopes.PAYER
        );

        bytes memory data = _data(delegateAccount, Scopes.OPERATOR, _buildK1Auth(spPk, hash));
        vm.expectRevert(DelegateAuthenticator.InvalidNestedSignature.selector);
        delegateAuthenticator.authenticate(hash, data);

        // The same signer satisfies a PAYER mask.
        data = _data(delegateAccount, Scopes.PAYER, _buildK1Auth(spPk, hash));
        assertEq(
            delegateAuthenticator.authenticate(hash, data),
            delegateAuthenticator.delegateActorId(delegateAccount, Scopes.PAYER)
        );
    }

    /// @notice Expired nested OPERATOR actor on B is rejected: the Keystore treats it as unregistered.
    function test_authenticate_revert_expiredNestedOperator(uint256 ownerSeed, uint256 opSeed, bytes32 hash) public {
        uint256 ownerPk = _boundK1Pk(ownerSeed);
        uint256 opPk = _boundK1Pk(opSeed);
        vm.assume(vm.addr(ownerPk) != vm.addr(opPk));

        (address delegateAccount,) = _createK1Account(ownerPk);
        uint48 exp = uint48(block.timestamp + 100);
        _authorizeActorWithExpiry(
            delegateAccount, ownerPk, bytes32(uint256(uint160(vm.addr(opPk)))), k1Authenticator, Scopes.OPERATOR, exp
        );

        bytes memory data = _data(delegateAccount, Scopes.OPERATOR, _buildK1Auth(opPk, hash));
        assertEq(
            delegateAuthenticator.authenticate(hash, data),
            delegateAuthenticator.delegateActorId(delegateAccount, Scopes.OPERATOR)
        );

        vm.warp(uint256(exp) + 1);
        vm.expectRevert(DelegateAuthenticator.InvalidNestedSignature.selector);
        delegateAuthenticator.authenticate(hash, data);
    }

    /// @notice Mask isolation: A grants `delegateActorId(B, OWNER)` OWNER scope and `delegateActorId(B, OPERATOR)`
    ///         only OPERATOR scope. B's owner can use either class; B's operator can only reach the OPERATOR class.
    function test_authenticate_maskedDelegationEndToEnd(uint256 bOwnerSeed, uint256 bOpSeed, bytes32 hash) public {
        uint256 bOwnerPk = _boundK1Pk(bOwnerSeed);
        uint256 bOpPk = _boundK1Pk(bOpSeed);
        vm.assume(vm.addr(bOwnerPk) != vm.addr(bOpPk));

        (address accountB,) = _createK1Account(bOwnerPk);
        _authorizeActorWithScope(
            accountB, bOwnerPk, bytes32(uint256(uint160(vm.addr(bOpPk)))), k1Authenticator, Scopes.OPERATOR
        );

        uint256 aOwnerPk = 0xAA01;
        (address accountA,) = _createK1Account(aOwnerPk);
        bytes32 ownerClass = delegateAuthenticator.delegateActorId(accountB, Scopes.OWNER);
        bytes32 operatorClass = delegateAuthenticator.delegateActorId(accountB, Scopes.OPERATOR);
        _authorizeActorWithScope(accountA, aOwnerPk, ownerClass, address(delegateAuthenticator), Scopes.OWNER);
        _authorizeActorWithScope(accountA, aOwnerPk, operatorClass, address(delegateAuthenticator), Scopes.OPERATOR);

        // B's owner authenticates on A with OWNER scope through the OWNER class.
        bytes memory ownerAuth = abi.encodePacked(
            address(delegateAuthenticator), _data(accountB, Scopes.OWNER, _buildK1Auth(bOwnerPk, hash))
        );
        bytes32 id1 = keystore.authenticateActor(accountA, hash, ownerAuth);
        assertEq(id1, ownerClass);
        assertEq(keystore.getActorConfig(accountA, id1).scope, Scopes.OWNER);

        // B's operator authenticates on A with OPERATOR scope through the OPERATOR class.
        bytes memory opAuth = abi.encodePacked(
            address(delegateAuthenticator), _data(accountB, Scopes.OPERATOR, _buildK1Auth(bOpPk, hash))
        );
        bytes32 id2 = keystore.authenticateActor(accountA, hash, opAuth);
        assertEq(id2, operatorClass);
        assertEq(keystore.getActorConfig(accountA, id2).scope, Scopes.OPERATOR);

        // B's operator cannot claim the OWNER class.
        bytes memory escalation = _data(accountB, Scopes.OWNER, _buildK1Auth(bOpPk, hash));
        vm.expectRevert(DelegateAuthenticator.InvalidNestedSignature.selector);
        delegateAuthenticator.authenticate(hash, escalation);
    }

    /// @notice Delegate actorIds never collide with right-aligned k1 actorIds.
    function test_delegateActorId_neverCollidesWithK1(address delegate, uint8 mask) public view {
        vm.assume(mask != 0);
        bytes32 id = delegateAuthenticator.delegateActorId(delegate, mask);
        assertEq(uint8(uint256(id) >> 248), mask);
        assertTrue(id != ActorId.fromAddress(delegate));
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

        // Account B has the 2-of-2 ThresholdAuthenticator as OWNER.
        Keystore.InitialActor[] memory bActors = new Keystore.InitialActor[](1);
        bActors[0] = Keystore.InitialActor({
            actorId: cfgId, authenticator: address(thresholdAuthenticator), expiry: 0, scope: Scopes.OWNER
        });
        address accountB = factory.createAccount(bytes32("treasuryB"), defaultAccountImplementation, bActors);

        // Build Threshold proof over `hash` for accountB.
        bytes32 approvalDigest = thresholdAuthenticator.approvalDigest(hash, cfgId);
        ThresholdAuthenticator.Approval[] memory approvals = new ThresholdAuthenticator.Approval[](2);
        approvals[0] = ThresholdAuthenticator.Approval({ownerIndex: 0, signature: _signDigest(pk1, approvalDigest)});
        approvals[1] = ThresholdAuthenticator.Approval({ownerIndex: 1, signature: _signDigest(pk2, approvalDigest)});
        bytes memory thresholdAuth = abi.encodePacked(address(thresholdAuthenticator), abi.encode(cfg, approvals));

        // DelegateAuthenticator resolves accountB's OWNER class via its Threshold owner.
        bytes memory data = _data(accountB, Scopes.OWNER, thresholdAuth);
        assertEq(
            delegateAuthenticator.authenticate(hash, data),
            delegateAuthenticator.delegateActorId(accountB, Scopes.OWNER)
        );
    }
}
