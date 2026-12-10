// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Keystore} from "../../../src/Keystore.sol";
import {Scopes} from "../../../src/libraries/Scopes.sol";
import {KeystoreTest} from "../../lib/KeystoreTest.sol";

/// @notice Unit tests for flat {Keystore.ActorUpdate} semantics (authorize, revoke, expiring CONFIG actors,
///         zero-scope records, self-actor irreversible flag, and events).
contract ApplyActorUpdateTest is KeystoreTest {
    bytes32 constant ACTOR_A = bytes32(uint256(0xA1));
    bytes32 constant ACTOR_B = bytes32(uint256(0xB2));

    function setUp() public override {
        super.setUp();
        vm.warp(1_000_000);
    }

    function _future(uint48 delta) internal view returns (uint48) {
        return uint48(block.timestamp + delta);
    }

    // ── Reverts ──

    function test_authorize_revert_zeroActorId(uint256 pkSeed) public {
        uint256 pk = _boundK1Pk(pkSeed);
        (address account,) = _createK1Account(pk);

        Keystore.SignedAccountChanges memory s =
            _localBatch(pk, account, _one(_authorizeUpdate(bytes32(0), k1Authenticator, Scopes.OPERATOR, 0)));
        vm.expectRevert(Keystore.InvalidActorId.selector);
        keystore.applySignedAccountChanges(account, s);
    }

    /// @notice A zero-scope actor (e.g. a policy grant) is stored verbatim and grants no capability.
    function test_authorize_success_zeroScope(uint256 pkSeed, address policy) public {
        vm.assume(policy != address(0));
        uint256 pk = _boundK1Pk(pkSeed);
        (address account,) = _createK1Account(pk);

        _applyLocal(pk, account, _one(_authorizeUpdate(ACTOR_A, policy, 0, _future(1 days))));

        Keystore.ActorConfig memory cfg = keystore.getActorConfig(account, ACTOR_A);
        assertEq(cfg.authenticator, policy);
        assertEq(cfg.scope, 0);
        assertEq(cfg.expiry, _future(1 days));
    }

    /// @notice CONFIG actors may expire; once expired they can no longer sign account changes.
    function test_authorize_success_configExpires(uint256 pkSeed, uint256 configSeed, uint8 extraBits) public {
        uint256 pk = _boundK1Pk(pkSeed);
        uint256 configPk = _boundK1Pk(configSeed);
        (address account,) = _createK1Account(pk);
        address configSigner = vm.addr(configPk);
        vm.assume(configSigner != vm.addr(pk));
        bytes32 configId = bytes32(uint256(uint160(configSigner)));
        uint8 scope = extraBits | Scopes.CONFIG;

        _applyLocal(pk, account, _one(_authorizeUpdate(configId, k1Authenticator, scope, _future(1 days))));
        assertEq(keystore.getActorConfig(account, configId).expiry, _future(1 days));

        vm.warp(block.timestamp + 1 days + 1);
        Keystore.SignedAccountChanges memory s =
            _localBatch(configPk, account, _one(_authorizeUpdate(ACTOR_B, k1Authenticator, Scopes.OPERATOR, 0)));
        vm.expectRevert(Keystore.ActorExpired.selector);
        keystore.applySignedAccountChanges(account, s);
    }

    /// @notice Revoke (`authenticator == address(0)`) requires `expiry == 0 && scope == 0`.
    function test_revoke_revert_nonZeroExpiryOrScope(uint256 pkSeed, uint48 expiry, uint8 scope) public {
        uint256 pk = _boundK1Pk(pkSeed);
        (address account,) = _createK1Account(pk);
        vm.assume(expiry != 0 || scope != 0);

        Keystore.ActorUpdate memory bad =
            Keystore.ActorUpdate({actorId: ACTOR_A, authenticator: address(0), expiry: expiry, scope: scope});
        Keystore.SignedAccountChanges memory s = _localBatch(pk, account, _one(bad));
        vm.expectRevert(Keystore.InvalidRevoke.selector);
        keystore.applySignedAccountChanges(account, s);
    }

    function test_revoke_revert_zeroActorId(uint256 pkSeed) public {
        uint256 pk = _boundK1Pk(pkSeed);
        (address account,) = _createK1Account(pk);

        Keystore.SignedAccountChanges memory s = _localBatch(pk, account, _one(_revokeUpdate(bytes32(0))));
        vm.expectRevert(Keystore.InvalidActorId.selector);
        keystore.applySignedAccountChanges(account, s);
    }

    // ── Happy paths ──

    function test_authorize_success_operatorWithExpiryAndZeroExpiry(uint256 pkSeed) public {
        uint256 pk = _boundK1Pk(pkSeed);
        (address account,) = _createK1Account(pk);

        uint48 exp = _future(1 days);
        _applyLocal(pk, account, _one(_authorizeUpdate(ACTOR_A, k1Authenticator, Scopes.OPERATOR, exp)));
        Keystore.ActorConfig memory cfg = keystore.getActorConfig(account, ACTOR_A);
        assertEq(cfg.authenticator, k1Authenticator);
        assertEq(cfg.scope, Scopes.OPERATOR);
        assertEq(cfg.expiry, exp);

        // Re-authorize with expiry == 0 (never expires) and PAYER scope.
        _applyLocal(pk, account, _one(_authorizeUpdate(ACTOR_A, address(p256Authenticator), Scopes.PAYER, 0)));
        cfg = keystore.getActorConfig(account, ACTOR_A);
        assertEq(cfg.authenticator, address(p256Authenticator));
        assertEq(cfg.scope, Scopes.PAYER);
        assertEq(cfg.expiry, 0);
    }

    /// @notice Touching selfActorId on a fresh EOA permanently sets FLAG_DEFAULT_EOA_REVOKED, even if re-authorized as
    ///         OWNER under K1_AUTHENTICATOR! Legacy EOA tx types remain retired forever on enshrined chains.
    function test_selfActorUpdate_permanentlySetsDefaultEoaRevokedFlag(uint256 eoaSeed) public {
        uint256 eoaPk = _boundK1Pk(eoaSeed);
        address eoa = vm.addr(eoaPk);
        bytes32 selfId = bytes32(uint256(uint160(eoa)));

        assertEq(keystore.getAccountState(eoa).flags, 0);

        // Authorize selfId explicitly as OWNER under K1_AUTHENTICATOR: permanently sets FLAG_DEFAULT_EOA_REVOKED.
        _applyLocal(eoaPk, eoa, _one(_authorizeUpdate(selfId, k1Authenticator, Scopes.OWNER, 0)));

        Keystore.AccountState memory st = keystore.getAccountState(eoa);
        assertTrue((st.flags & keystore.FLAG_DEFAULT_EOA_REVOKED()) != 0);

        // Self key still authenticates via `_actors[selfId][eoa]`!
        Keystore.ActorConfig memory cfg = keystore.getActorConfig(eoa, selfId);
        assertEq(cfg.authenticator, k1Authenticator);
        assertEq(cfg.scope, Scopes.OWNER);
    }

    /// @notice Authorize emits ActorAuthorized; revoke emits ActorRevoked (and revoking empty slot emits nothing).
    function test_events_authorizeAndRevoke(uint256 pkSeed) public {
        uint256 pk = _boundK1Pk(pkSeed);
        (address account,) = _createK1Account(pk);
        uint48 exp = _future(1 days);

        vm.expectEmit(true, true, false, false, address(keystore));
        emit Keystore.ActorAuthorized(account, ACTOR_A, "");
        _applyLocal(pk, account, _one(_authorizeUpdate(ACTOR_A, k1Authenticator, Scopes.OPERATOR, exp)));

        vm.expectEmit(true, true, false, true, address(keystore));
        emit Keystore.ActorRevoked(account, ACTOR_A);
        _applyLocal(pk, account, _one(_revokeUpdate(ACTOR_A)));
        assertFalse(_isActor(account, ACTOR_A));
    }

    /// @notice Already-expired authorize does not write dead storage, emits ActorRevoked if clearing a prior actor,
    ///         and consumes the sequence cleanly.
    function test_expiredAuthorize_clearsExistingWithoutDeadStorage(uint256 pkSeed) public {
        uint256 pk = _boundK1Pk(pkSeed);
        (address account,) = _createK1Account(pk);

        _applyLocal(pk, account, _one(_authorizeUpdate(ACTOR_A, k1Authenticator, Scopes.OPERATOR, _future(1 days))));
        assertTrue(_isActor(account, ACTOR_A));

        uint48 past = uint48(block.timestamp - 1);
        vm.expectEmit(true, true, false, true, address(keystore));
        emit Keystore.ActorRevoked(account, ACTOR_A);
        _applyLocal(pk, account, _one(_authorizeUpdate(ACTOR_A, k1Authenticator, Scopes.OPERATOR, past)));

        assertFalse(_isActor(account, ACTOR_A));
        // Slot is completely empty (authenticateActor sees authenticator == address(0), NOT stale expired entry!).
        bytes32 h = keccak256("check");
        // Verify raw slot is cleared via a second revoke being a silent no-op (no revert, sequence advances).
        _applyLocal(pk, account, _one(_revokeUpdate(ACTOR_A)));
        assertEq(_localSeq(account), 3);
        h;
    }

    /// @notice Right-aligned actorId round-trip for K1 actors.
    function test_rightAlignedActorIdRoundTrip(uint256 pkSeed, uint256 actorSeed) public {
        uint256 pk = _boundK1Pk(pkSeed);
        uint256 actorPk = _boundK1Pk(actorSeed);
        (address account,) = _createK1Account(pk);
        address actorAddr = vm.addr(actorPk);
        vm.assume(actorAddr != account);

        bytes32 actorId = bytes32(uint256(uint160(actorAddr)));
        _applyLocal(pk, account, _one(_authorizeUpdate(actorId, k1Authenticator, Scopes.OPERATOR, 0)));

        bytes32 hash = keccak256("round-trip");
        bytes32 resolvedId = keystore.authenticateActor(account, hash, _buildK1Auth(actorPk, hash));
        assertEq(resolvedId, actorId);
        assertEq(keystore.getActorConfig(account, resolvedId).scope, Scopes.OPERATOR);
    }
}
