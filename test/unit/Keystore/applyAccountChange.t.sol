// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Keystore} from "../../../src/Keystore.sol";
import {Scopes} from "../../../src/libraries/Scopes.sol";
import {KeystoreTest} from "../../lib/KeystoreTest.sol";

/// @notice Tests for {Keystore.applySignedAccountChanges} channel sequencing, flags, batching, and multichain replay.
contract AccountChangeChannelTest is KeystoreTest {
    bytes32 constant ACTOR_A = bytes32(uint256(0xA1));
    bytes32 constant ACTOR_B = bytes32(uint256(0xB2));

    function setUp() public override {
        super.setUp();
        vm.warp(1_000_000);
    }

    function _future(uint48 delta) internal view returns (uint48) {
        return uint48(block.timestamp + delta);
    }

    /// @notice Both Local and Multichain channels start cleanly at 0 on newly initialized accounts (FLAG_INITIALIZED
    ///         tracks initialization without shifting localSequence to 1).
    function test_sequencesStartAtZeroAfterInit(uint256 pkSeed) public {
        uint256 pk = _boundK1Pk(pkSeed);
        (address account,) = _createK1Account(pk);

        Keystore.AccountState memory st = keystore.getAccountState(account);
        assertEq(st.localSequence, 0);
        assertEq(st.multichainSequence, 0);
        assertEq(st.flags, keystore.FLAG_INITIALIZED() | keystore.FLAG_DEFAULT_EOA_REVOKED());
    }

    /// @notice Local channel increments only localSequence; Multichain channel increments only multichainSequence.
    function test_channelsAreIndependent(uint256 pkSeed) public {
        uint256 pk = _boundK1Pk(pkSeed);
        (address account,) = _createK1Account(pk);

        _applyLocal(pk, account, _one(_authorizeUpdate(ACTOR_A, k1Authenticator, Scopes.OPERATOR, _future(1 days))));
        assertEq(_localSeq(account), 1);
        assertEq(_multichainSeq(account), 0);

        _applyMultichain(pk, account, _one(_authorizeUpdate(ACTOR_B, k1Authenticator, Scopes.SPONSOR, _future(1 days))));
        assertEq(_localSeq(account), 1);
        assertEq(_multichainSeq(account), 1);
    }

    /// @notice First signed write on a fresh EOA sets FLAG_INITIALIZED (closing importAccount) while leaving
    ///         FLAG_DEFAULT_EOA_REVOKED unset unless selfActorId was touched.
    function test_firstSignedWriteOnEoa_setsInitializedFlagAndBlocksImport(uint256 eoaSeed) public {
        uint256 eoaPk = _boundK1Pk(eoaSeed);
        address eoa = vm.addr(eoaPk);

        _applyMultichain(eoaPk, eoa, _one(_authorizeUpdate(ACTOR_A, k1Authenticator, Scopes.OPERATOR, _future(1 days))));

        Keystore.AccountState memory st = keystore.getAccountState(eoa);
        assertEq(st.multichainSequence, 1);
        assertEq(st.localSequence, 0);
        assertEq(st.flags, keystore.FLAG_INITIALIZED()); // DEFAULT_EOA_REVOKED still unset!

        vm.expectRevert(Keystore.AlreadyInitialized.selector);
        vm.prank(eoa);
        keystore.importAccount();
    }

    /// @notice Replaying the same sequenced batch reverts BadSequence.
    function test_replaySameBatch_revertsBadSequence(uint256 pkSeed) public {
        uint256 pk = _boundK1Pk(pkSeed);
        (address account,) = _createK1Account(pk);

        Keystore.SignedAccountChanges memory batch = _localBatch(
            pk, account, _one(_authorizeUpdate(ACTOR_A, k1Authenticator, Scopes.OPERATOR, _future(1 days)))
        );
        keystore.applySignedAccountChanges(account, batch);

        vm.expectRevert(abi.encodeWithSelector(Keystore.BadSequence.selector, uint64(1), uint64(0)));
        keystore.applySignedAccountChanges(account, batch);
    }

    /// @notice Empty update batch reverts EmptyChangeSet.
    function test_emptyBatch_reverts(uint256 pkSeed) public {
        uint256 pk = _boundK1Pk(pkSeed);
        (address account,) = _createK1Account(pk);

        Keystore.SignedAccountChanges memory batch = _localBatch(pk, account, new Keystore.ActorUpdate[](0));
        vm.expectRevert(Keystore.EmptyChangeSet.selector);
        keystore.applySignedAccountChanges(account, batch);
    }

    /// @notice Only ADMIN signers may apply account changes; OPERATOR and SPONSOR revert UnauthorizedAccountChange.
    function test_nonAdminSigner_revertsUnauthorizedAccountChange(
        uint256 ownerSeed,
        uint256 opSeed,
        uint256 sponsorSeed
    ) public {
        uint256 ownerPk = _boundK1Pk(ownerSeed);
        uint256 opPk = _boundK1Pk(opSeed);
        uint256 sponsorPk = _boundK1Pk(sponsorSeed);
        vm.assume(vm.addr(ownerPk) != vm.addr(opPk));
        vm.assume(vm.addr(ownerPk) != vm.addr(sponsorPk));
        vm.assume(vm.addr(opPk) != vm.addr(sponsorPk));

        (address account,) = _createK1Account(ownerPk);
        _authorizeActorWithScope(
            account, ownerPk, bytes32(uint256(uint160(vm.addr(opPk)))), k1Authenticator, Scopes.OPERATOR
        );
        _authorizeActorWithScope(
            account, ownerPk, bytes32(uint256(uint160(vm.addr(sponsorPk)))), k1Authenticator, Scopes.SPONSOR
        );

        Keystore.SignedAccountChanges memory opBatch =
            _localBatch(opPk, account, _one(_authorizeUpdate(ACTOR_A, k1Authenticator, Scopes.OPERATOR, 0)));
        vm.expectRevert(Keystore.UnauthorizedAccountChange.selector);
        keystore.applySignedAccountChanges(account, opBatch);

        Keystore.SignedAccountChanges memory spBatch =
            _localBatch(sponsorPk, account, _one(_authorizeUpdate(ACTOR_A, k1Authenticator, Scopes.OPERATOR, 0)));
        vm.expectRevert(Keystore.UnauthorizedAccountChange.selector);
        keystore.applySignedAccountChanges(account, spBatch);
    }

    /// @notice New-chain catch-up: historical expired Multichain batches advance sequence without reverting and clear
    ///         any prior live actor at that actorId rather than writing dead storage, converging to the final live grant.
    function test_multichain_expiredHistoryReplaysToLiveGrant(uint256 pkSeed) public {
        uint256 pk = _boundK1Pk(pkSeed);
        (address account,) = _createK1Account(pk);

        uint48 expiredOld = uint48(block.timestamp - 2);
        uint48 expiredMid = uint48(block.timestamp - 1);
        uint48 liveNow = _future(365 days);

        // Pre-seed ACTOR_A as live, then replay an already-expired update: must clear ACTOR_A, not leave stale live state!
        _applyLocal(pk, account, _one(_authorizeUpdate(ACTOR_A, k1Authenticator, Scopes.OPERATOR, liveNow)));
        assertTrue(_isActor(account, ACTOR_A));

        _applyMultichain(pk, account, _one(_authorizeUpdate(ACTOR_A, k1Authenticator, Scopes.OPERATOR, expiredOld)));
        assertFalse(_isActor(account, ACTOR_A));
        assertEq(_multichainSeq(account), 1);

        _applyMultichain(pk, account, _one(_authorizeUpdate(ACTOR_A, k1Authenticator, Scopes.OPERATOR, expiredMid)));
        assertFalse(_isActor(account, ACTOR_A));
        assertEq(_multichainSeq(account), 2);

        _applyMultichain(pk, account, _one(_authorizeUpdate(ACTOR_A, k1Authenticator, Scopes.OPERATOR, liveNow)));
        assertTrue(_isActor(account, ACTOR_A));
        assertEq(keystore.getActorConfig(account, ACTOR_A).expiry, liveNow);
        assertEq(_multichainSeq(account), 3);
    }

    /// @notice Atomic key rotation in a single batch: authorize new admin + revoke old admin.
    function test_atomicAdminRotationInSingleBatch(uint256 oldSeed, uint256 newSeed) public {
        uint256 oldPk = _boundK1Pk(oldSeed);
        uint256 newPk = _boundK1Pk(newSeed);
        vm.assume(vm.addr(oldPk) != vm.addr(newPk));

        (address account, bytes32 oldId) = _createK1Account(oldPk);
        bytes32 newId = bytes32(uint256(uint160(vm.addr(newPk))));

        Keystore.ActorUpdate[] memory updates = new Keystore.ActorUpdate[](2);
        updates[0] = _authorizeUpdate(newId, k1Authenticator, Scopes.ADMIN, 0);
        updates[1] = _revokeUpdate(oldId);

        _applyLocal(oldPk, account, updates);

        assertFalse(_isActor(account, oldId));
        assertTrue(_isActor(account, newId));

        // New admin can now authorize further actors; old admin cannot.
        _applyLocal(newPk, account, _one(_authorizeUpdate(ACTOR_A, k1Authenticator, Scopes.SPONSOR, 0)));
        assertTrue(_isActor(account, ACTOR_A));
    }

    /// @notice Local and Multichain sequence saturation at type(uint64).max reverts SequenceSaturated.
    function test_sequenceSaturation_reverts(uint256 pkSeed) public {
        uint256 pk = _boundK1Pk(pkSeed);
        (address account,) = _createK1Account(pk);

        _forceLocalSequence(account, type(uint64).max);
        Keystore.SignedAccountChanges memory sLocal =
            _localBatch(pk, account, _one(_authorizeUpdate(ACTOR_A, k1Authenticator, Scopes.OPERATOR, 0)));
        vm.expectRevert(Keystore.SequenceSaturated.selector);
        keystore.applySignedAccountChanges(account, sLocal);

        _forceMultichainSequence(account, type(uint64).max);
        Keystore.SignedAccountChanges memory sMc =
            _multichainBatch(pk, account, _one(_authorizeUpdate(ACTOR_A, k1Authenticator, Scopes.OPERATOR, 0)));
        vm.expectRevert(Keystore.SequenceSaturated.selector);
        keystore.applySignedAccountChanges(account, sMc);
    }

    /// @notice Deleted v1 entrypoints / lock functions are absent from the ABI.
    function test_deletedEntryPointsAbsent(uint256 pkSeed) public {
        (address account,) = _createK1Account(_boundK1Pk(pkSeed));

        (bool ok1,) = address(keystore).call(abi.encodeWithSignature("isLocked(address)", account));
        assertFalse(ok1);

        (bool ok2,) =
            address(keystore).call(abi.encodeWithSignature("getPolicyManager(address,bytes32)", account, ACTOR_A));
        assertFalse(ok2);
    }
}
