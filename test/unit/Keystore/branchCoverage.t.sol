// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Keystore} from "../../../src/Keystore.sol";
import {Scopes} from "../../../src/libraries/Scopes.sol";
import {KeystoreTest} from "../../lib/KeystoreTest.sol";

/// @notice Targeted branch-coverage tests for defensive guards and view helpers in {Keystore}.
contract KeystoreBranchCoverageTest is KeystoreTest {
    uint256 constant OWNER_PK = 0xB0B;

    function test_applySignedAccountChanges_revert_zeroAccount() public {
        Keystore.SignedAccountChanges memory s = Keystore.SignedAccountChanges({
            channel: Keystore.AccountChangeChannel.Local,
            sequence: 0,
            updates: new Keystore.ActorUpdate[](0),
            signature: ""
        });
        vm.expectRevert(Keystore.ZeroAccount.selector);
        keystore.applySignedAccountChanges(address(0), s);
    }

    function test_revoke_success_unknownActorNoop() public {
        (address account,) = _createK1Account(OWNER_PK);
        bytes32 ghost = bytes32(uint256(0xDEAD));
        uint64 sequenceBefore = _localSeq(account);
        _applyLocal(OWNER_PK, account, _one(_revokeUpdate(ghost)));
        assertEq(_localSeq(account), sequenceBefore + 1);
        assertFalse(_isActor(account, ghost));
    }

    function test_getActorConfig_selfExpiredReturnsEmpty() public {
        uint256 eoaPk = 0xE0A;
        address eoa = vm.addr(eoaPk);
        bytes32 selfId = bytes32(uint256(uint160(eoa)));

        uint48 expiry = uint48(block.timestamp + 1 hours);
        _applyLocal(eoaPk, eoa, _one(_authorizeUpdate(selfId, k1Authenticator, Scopes.OPERATOR, expiry)));
        _disableEcdsa(eoa, address(0xD1));

        assertEq(keystore.getActorConfig(eoa, selfId).authenticator, k1Authenticator);

        vm.warp(block.timestamp + 2 hours);

        Keystore.ActorConfig memory cfg = keystore.getActorConfig(eoa, selfId);
        assertEq(cfg.authenticator, address(0));
        assertEq(cfg.expiry, 0);
        assertEq(cfg.scope, 0);
    }

    function test_getActorConfig_unknownNonSelfActor_returnsEmpty() public {
        (address account,) = _createK1Account(OWNER_PK);
        bytes32 ghost = bytes32(uint256(0xDEAD));
        Keystore.ActorConfig memory cfg = keystore.getActorConfig(account, ghost);
        assertEq(cfg.authenticator, address(0));
        assertEq(cfg.expiry, 0);
        assertEq(cfg.scope, 0);
    }

    function test_changesDigestForChain_matchesChangesDigest() public {
        (address account,) = _createK1Account(OWNER_PK);
        Keystore.ActorUpdate[] memory updates =
            _one(_authorizeUpdate(bytes32(uint256(1)), k1Authenticator, Scopes.PAYER, 0));

        assertEq(
            keystore.changesDigest(account, Keystore.AccountChangeChannel.Local, 0, updates),
            keystore.changesDigestForChain(account, block.chainid, 0, updates)
        );
        assertEq(
            keystore.changesDigest(account, Keystore.AccountChangeChannel.Multichain, 0, updates),
            keystore.changesDigestForChain(account, 0, 0, updates)
        );
    }

    /// @notice Verify all outer domain typehashes start in the RLP string range 0x80..0xbf (cannot collide with tx hashes).
    function test_typehashesInRlpStringRange() public view {
        uint8 bInit = uint8(keystore.ACTOR_INITIALIZATION_TYPEHASH()[0]);
        uint8 bChanges = uint8(keystore.SIGNED_ACCOUNT_CHANGES_TYPEHASH()[0]);
        uint8 bMsg = uint8(keystore.SIGNED_MESSAGE_TYPEHASH()[0]);

        assertTrue(bInit >= 0x80 && bInit <= 0xbf, "ACTOR_INITIALIZATION_TYPEHASH out of 0x80..0xbf");
        assertTrue(bChanges >= 0x80 && bChanges <= 0xbf, "SIGNED_ACCOUNT_CHANGES_TYPEHASH out of 0x80..0xbf");
        assertTrue(bMsg >= 0x80 && bMsg <= 0xbf, "SIGNED_MESSAGE_TYPEHASH out of 0x80..0xbf");
    }

    /// @notice Normative word layouts: an actor word decodes as authenticator (bits 0..159), expiry (160..207),
    ///         scope (208..215); an account-state word keeps bits 160..207 zero, so it never decodes as expiring.
    function test_storageWordLayouts(uint64 localSeq, uint64 multichainSeq, address auth, uint48 expiry, uint8 scope)
        public
    {
        vm.assume(auth != address(0) && expiry > block.timestamp);
        (address account,) = _createK1Account(OWNER_PK);
        _forceLocalSequence(account, localSeq);
        _forceMultichainSequence(account, multichainSeq);
        uint64 seq = _localSeq(account);
        vm.assume(seq < type(uint64).max);

        bytes32 actorId = bytes32(uint256(0xA1));
        _applyLocal(OWNER_PK, account, _one(_authorizeUpdate(actorId, auth, scope, expiry)));

        assertEq(vm.load(address(keystore), _actorSlot(actorId, account)), _actorWord(auth, expiry, scope));
        uint256 state = uint256(vm.load(address(keystore), _accountStateSlot(account)));
        assertEq((state >> 160) & type(uint48).max, 0);
    }
}
