// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Keystore} from "../../../src/Keystore.sol";
import {Scopes} from "../../../src/libraries/Scopes.sol";
import {KeystoreTest} from "../../lib/KeystoreTest.sol";

/// @notice Branch-complete, fuzzed test suite for {Keystore.authenticateActor}, {Keystore.validateSignature},
///         {Keystore.getActorConfig}, and {Keystore.getAccountState}.
contract AuthenticateTest is KeystoreTest {
    // ══════════════════════════════════════════════
    //  REVERTS
    // ══════════════════════════════════════════════

    function test_authenticateActor_revert_invalidAuthLength(
        address account,
        bytes32 hash,
        uint256 lenSeed,
        uint256 fillSeed
    ) public {
        uint256 len = bound(lenSeed, 0, 19);
        bytes memory auth = new bytes(len);
        for (uint256 i; i < len; ++i) {
            auth[i] = bytes1(uint8(uint256(keccak256(abi.encode(fillSeed, i)))));
        }

        vm.expectRevert(Keystore.InvalidAuthLength.selector);
        keystore.authenticateActor(account, hash, auth);
    }

    function test_authenticateActor_revert_authenticationFailed_p256(
        address account,
        uint256 pkSeed,
        bytes32 hash,
        bytes32 wrongHash
    ) public {
        vm.assume(hash != wrongHash);
        uint256 pk = _boundP256Pk(pkSeed);
        bytes memory auth = abi.encodePacked(address(p256Authenticator), _p256SignData(pk, hash));

        vm.expectRevert(Keystore.AuthenticationFailed.selector);
        keystore.authenticateActor(account, wrongHash, auth);
    }

    function test_authenticateActor_revert_authenticationFailed_webAuthn(
        address account,
        uint256 pkSeed,
        bytes32 hash,
        bytes32 wrongHash
    ) public {
        vm.assume(hash != wrongHash);
        uint256 pk = _boundP256Pk(pkSeed);
        bytes memory auth = abi.encodePacked(address(webAuthnAuthenticator), _webauthnSignData(pk, hash));

        vm.expectRevert(Keystore.AuthenticationFailed.selector);
        keystore.authenticateActor(account, wrongHash, auth);
    }

    function test_authenticateActor_revert_policyAuthenticatorCannotSign(
        uint256 ownerSeed,
        bytes32 policyActorId,
        bytes32 hash,
        bytes calldata extraData
    ) public {
        vm.assume(policyActorId != bytes32(0));
        uint256 ownerPk = _boundK1Pk(ownerSeed);
        (address account,) = _createK1Account(ownerPk);

        address policyAuth = keystore.POLICY_AUTHENTICATOR();
        _authorizeActorWithScope(account, ownerPk, policyActorId, policyAuth, Scopes.POLICY);

        Keystore.ActorConfig memory cfg = keystore.getActorConfig(account, policyActorId);
        assertEq(cfg.authenticator, policyAuth);
        assertEq(cfg.scope, Scopes.POLICY);

        bytes memory auth = abi.encodePacked(policyAuth, extraData);
        vm.expectRevert(Keystore.AuthenticationFailed.selector);
        keystore.authenticateActor(account, hash, auth);

        vm.expectRevert(Keystore.AuthenticationFailed.selector);
        keystore.validateSignature(account, hash, _wrapLocal(auth));
    }

    function test_authenticateActor_revert_authenticatorMismatch_k1Unregistered(
        uint256 ownerSeed,
        uint256 strangerSeed,
        bytes32 hash
    ) public {
        uint256 ownerPk = _boundK1Pk(ownerSeed);
        uint256 strangerPk = _boundK1Pk(strangerSeed);
        vm.assume(vm.addr(ownerPk) != vm.addr(strangerPk));

        (address account,) = _createK1Account(ownerPk);
        vm.assume(vm.addr(strangerPk) != account);

        vm.expectRevert(Keystore.AuthenticatorMismatch.selector);
        keystore.authenticateActor(account, hash, _buildK1Auth(strangerPk, hash));
    }

    function test_authenticateActor_revert_authenticatorMismatch_p256Unregistered(
        address account,
        uint256 pkSeed,
        bytes32 hash
    ) public {
        uint256 pk = _boundP256Pk(pkSeed);
        bytes memory auth = abi.encodePacked(address(p256Authenticator), _p256SignData(pk, hash));

        vm.expectRevert(Keystore.AuthenticatorMismatch.selector);
        keystore.authenticateActor(account, hash, auth);
    }

    function test_authenticateActor_revert_authenticatorMismatch_crossAuthenticator(
        uint256 ownerSeed,
        uint256 pkSeed,
        bytes32 hash
    ) public {
        uint256 ownerPk = _boundK1Pk(ownerSeed);
        uint256 pk = _boundP256Pk(pkSeed);

        (address account,) = _createK1Account(ownerPk);
        _authorizeActorWithScope(account, ownerPk, _p256ActorId(pk), address(p256Authenticator), Scopes.OWNER);

        bytes memory auth = abi.encodePacked(address(webAuthnAuthenticator), _webauthnSignData(pk, hash));
        vm.expectRevert(Keystore.AuthenticatorMismatch.selector);
        keystore.authenticateActor(account, hash, auth);
    }

    function test_authenticateActor_revert_authenticatorMismatch_revokedActor(
        uint256 ownerSeed,
        uint256 actorSeed,
        bytes32 hash
    ) public {
        uint256 ownerPk = _boundK1Pk(ownerSeed);
        uint256 actorPk = _boundK1Pk(actorSeed);
        vm.assume(vm.addr(ownerPk) != vm.addr(actorPk));

        (address account,) = _createK1Account(ownerPk);
        bytes32 actorId = bytes32(uint256(uint160(vm.addr(actorPk))));
        _authorizeActorWithScope(account, ownerPk, actorId, k1Authenticator, Scopes.OWNER);
        _revokeActor(account, ownerPk, actorId);

        vm.expectRevert(Keystore.AuthenticatorMismatch.selector);
        keystore.authenticateActor(account, hash, _buildK1Auth(actorPk, hash));
    }

    /// @notice After revoking self-actorId, FLAG_DEFAULT_EOA_REVOKED is permanently set and self K1 fails.
    function test_authenticateActor_revert_defaultEoaRevoked_afterSelfRevoke(uint256 eoaSeed, bytes32 hash) public {
        uint256 eoaPk = _boundK1Pk(eoaSeed);
        address eoa = vm.addr(eoaPk);
        bytes32 selfActorId = bytes32(uint256(uint160(eoa)));

        _revokeActor(eoa, eoaPk, selfActorId);

        assertTrue((keystore.getAccountState(eoa).flags & keystore.FLAG_DEFAULT_EOA_REVOKED()) != 0);
        vm.expectRevert(Keystore.DefaultEoaRevoked.selector);
        keystore.authenticateActor(eoa, hash, _buildK1Auth(eoaPk, hash));
    }

    /// @notice Re-authorizing self-actorId to a non-K1 authenticator sets FLAG_DEFAULT_EOA_REVOKED so self K1 fails.
    function test_authenticateActor_revert_selfNonK1AuthRejectsK1(uint256 eoaSeed, bytes32 hash) public {
        uint256 eoaPk = _boundK1Pk(eoaSeed);
        address eoa = vm.addr(eoaPk);
        bytes32 selfActorId = bytes32(uint256(uint160(eoa)));

        _authorizeActorWithScope(eoa, eoaPk, selfActorId, address(p256Authenticator), Scopes.OWNER);

        assertTrue((keystore.getAccountState(eoa).flags & keystore.FLAG_DEFAULT_EOA_REVOKED()) != 0);
        vm.expectRevert(Keystore.DefaultEoaRevoked.selector);
        keystore.authenticateActor(eoa, hash, _buildK1Auth(eoaPk, hash));
    }

    // ── K1 Signature Validation ──

    function test_authenticateActor_revert_invalidSignature_badLength(
        address account,
        bytes32 hash,
        uint256 lenSeed,
        uint256 fillSeed
    ) public {
        uint256 len = bound(lenSeed, 0, 200);
        vm.assume(len != 65);
        bytes memory data = new bytes(len);
        for (uint256 i; i < len; ++i) {
            data[i] = bytes1(uint8(uint256(keccak256(abi.encode(fillSeed, i)))));
        }

        vm.expectRevert(Keystore.InvalidSignature.selector);
        keystore.authenticateActor(account, hash, abi.encodePacked(k1Authenticator, data));
    }

    function test_authenticateActor_revert_invalidSignature_highS(uint256 eoaSeed, bytes32 hash) public {
        uint256 eoaPk = _boundK1Pk(eoaSeed);
        address eoa = vm.addr(eoaPk);

        (uint8 v, bytes32 r, bytes32 s) = vm.sign(eoaPk, hash);
        bytes32 highS = bytes32(SECP256K1_ORDER - uint256(s));
        uint8 flippedV = v == 27 ? 28 : 27;

        vm.expectRevert(Keystore.InvalidSignature.selector);
        keystore.authenticateActor(eoa, hash, abi.encodePacked(k1Authenticator, r, highS, flippedV));
    }

    function test_authenticateActor_revert_invalidSignature_badV(uint256 eoaSeed, bytes32 hash, uint8 vSeed) public {
        uint256 eoaPk = _boundK1Pk(eoaSeed);
        address eoa = vm.addr(eoaPk);
        vm.assume(vSeed != 27 && vSeed != 28);

        (, bytes32 r, bytes32 s) = vm.sign(eoaPk, hash);
        vm.expectRevert(Keystore.InvalidSignature.selector);
        keystore.authenticateActor(eoa, hash, abi.encodePacked(k1Authenticator, r, s, vSeed));
    }

    function test_authenticateActor_revert_invalidSignature_zeroRecovery(address account, bytes32 hash, uint256 sSeed)
        public
    {
        uint256 s = bound(sSeed, 1, (SECP256K1_ORDER - 1) / 2);
        bytes memory auth = abi.encodePacked(k1Authenticator, bytes32(0), bytes32(s), uint8(27));

        vm.expectRevert(Keystore.InvalidSignature.selector);
        keystore.authenticateActor(account, hash, auth);
    }

    function test_authenticateActor_revert_unknownAuthenticatorNoCode(
        address account,
        address authenticator,
        bytes32 hash,
        bytes calldata data
    ) public {
        vm.assume(uint160(authenticator) > uint160(k1Authenticator));
        vm.assume(authenticator.code.length == 0);

        vm.expectRevert();
        keystore.authenticateActor(account, hash, abi.encodePacked(authenticator, data));
    }

    // ══════════════════════════════════════════════
    //  HAPPY PATHS & TIMESTAMP-FREE EXPIRY RETURN
    // ══════════════════════════════════════════════

    /// @notice A fresh EOA authenticates via implicit self as OWNER with expiry 0.
    function test_authenticateActor_success_implicitEoaSelf(uint256 eoaSeed, bytes32 hash) public view {
        uint256 eoaPk = _boundK1Pk(eoaSeed);
        address eoa = vm.addr(eoaPk);

        (bytes32 actorId, uint8 scope, uint48 expiry) = keystore.authenticateActor(eoa, hash, _buildK1Auth(eoaPk, hash));
        assertEq(actorId, bytes32(uint256(uint160(eoa))));
        assertEq(scope, Scopes.OWNER);
        assertEq(expiry, 0);
    }

    /// @notice authenticateActor does NOT read block.timestamp: even after expiry, it returns the stored expiry so
    ///         EIP-8141 VERIFY frames / callers enforce expiry externally. validateSignature & getActorConfig DO enforce expiry.
    function test_authenticateActor_returnsExpiryWithoutCheckingTimestamp(
        uint256 ownerSeed,
        uint256 opSeed,
        uint48 expirySeed,
        bytes32 hash
    ) public {
        uint256 ownerPk = _boundK1Pk(ownerSeed);
        uint256 opPk = _boundK1Pk(opSeed);
        vm.assume(vm.addr(ownerPk) != vm.addr(opPk));

        (address account,) = _createK1Account(ownerPk);
        bytes32 opId = bytes32(uint256(uint160(vm.addr(opPk))));
        uint48 expiry = uint48(bound(uint256(expirySeed), block.timestamp + 1, uint256(type(uint48).max) - 10));

        _authorizeActorWithExpiry(account, ownerPk, opId, k1Authenticator, Scopes.OPERATOR, expiry);

        // Warp past expiry.
        vm.warp(uint256(expiry) + 1);

        // authenticateActor STILL returns (opId, OPERATOR, expiry) without reverting!
        (bytes32 outId, uint8 outScope, uint48 outExpiry) =
            keystore.authenticateActor(account, hash, _buildK1Auth(opPk, hash));
        assertEq(outId, opId);
        assertEq(outScope, Scopes.OPERATOR);
        assertEq(outExpiry, expiry);

        // getActorConfig is liveness-gated and returns all-zero once expired.
        assertEq(keystore.getActorConfig(account, opId).authenticator, address(0));

        // validateSignature enforces expiry and reverts ActorExpired.
        bytes memory env = _wrapLocal(_buildK1Auth(opPk, keystore.replaySafeHash(account, block.chainid, hash)));
        vm.expectRevert(Keystore.ActorExpired.selector);
        keystore.validateSignature(account, hash, env);
    }

    function test_authenticateActor_success_p256AndWebAuthn(
        uint256 ownerSeed,
        uint256 pkSeed,
        uint8 scopeSeed,
        bytes32 hash
    ) public {
        uint256 ownerPk = _boundK1Pk(ownerSeed);
        uint256 pk = _boundP256Pk(pkSeed);
        uint8 scope = uint8(bound(uint256(scopeSeed), 1, 0x7f));

        (address account,) = _createK1Account(ownerPk);
        bytes32 pid = _p256ActorId(pk);

        // P-256
        _authorizeActorWithScope(account, ownerPk, pid, address(p256Authenticator), scope);
        (bytes32 outId, uint8 outScope, uint48 outExpiry) = keystore.authenticateActor(
            account, hash, abi.encodePacked(address(p256Authenticator), _p256SignData(pk, hash))
        );
        assertEq(outId, pid);
        assertEq(outScope, scope);
        assertEq(outExpiry, 0);

        // Re-assign same actorId to WebAuthn
        _authorizeActorWithScope(account, ownerPk, pid, address(webAuthnAuthenticator), scope);
        (outId, outScope, outExpiry) = keystore.authenticateActor(
            account, hash, abi.encodePacked(address(webAuthnAuthenticator), _webauthnSignData(pk, hash))
        );
        assertEq(outId, pid);
        assertEq(outScope, scope);
        assertEq(outExpiry, 0);
    }

    /// @notice Downgrading an EOA's self-actorId moves it into `_actors`, permanently sets FLAG_DEFAULT_EOA_REVOKED,
    ///         and returns the downgraded scope & expiry.
    function test_authenticateActor_success_selfDowngradeSetsPermanentFlag(
        uint256 eoaSeed,
        uint48 expirySeed,
        bytes32 hash
    ) public {
        uint256 eoaPk = _boundK1Pk(eoaSeed);
        address eoa = vm.addr(eoaPk);
        bytes32 selfId = bytes32(uint256(uint160(eoa)));
        uint48 expiry = uint48(bound(uint256(expirySeed), block.timestamp + 1, uint256(type(uint48).max) - 1));

        _authorizeActorWithExpiry(eoa, eoaPk, selfId, k1Authenticator, Scopes.OPERATOR, expiry);

        assertTrue((keystore.getAccountState(eoa).flags & keystore.FLAG_DEFAULT_EOA_REVOKED()) != 0);
        (bytes32 outId, uint8 outScope, uint48 outExpiry) =
            keystore.authenticateActor(eoa, hash, _buildK1Auth(eoaPk, hash));
        assertEq(outId, selfId);
        assertEq(outScope, Scopes.OPERATOR);
        assertEq(outExpiry, expiry);
    }

    function test_authenticateActor_success_crossAccount(uint256 ownerSeed, bytes32 saltA, bytes32 saltB, bytes32 hash)
        public
    {
        uint256 ownerPk = _boundK1Pk(ownerSeed);
        vm.assume(saltA != saltB);

        (address accountA,) = _createK1AccountWithSalt(ownerPk, saltA);
        (address accountB,) = _createK1AccountWithSalt(ownerPk, saltB);

        bytes memory auth = _buildK1Auth(ownerPk, hash);
        (, uint8 scopeA,) = keystore.authenticateActor(accountA, hash, auth);
        (, uint8 scopeB,) = keystore.authenticateActor(accountB, hash, auth);
        assertEq(scopeA, Scopes.OWNER);
        assertEq(scopeB, Scopes.OWNER);
    }

    // ══════════════════════════════════════════════
    //  validateSignature
    // ══════════════════════════════════════════════

    function test_validateSignature_success_localAndMultichain(uint256 ownerSeed, bytes32 hash) public {
        uint256 ownerPk = _boundK1Pk(ownerSeed);
        (address account, bytes32 ownerId) = _createK1Account(ownerPk);

        bytes memory localAuth =
            _wrapLocal(_buildK1Auth(ownerPk, keystore.replaySafeHash(account, block.chainid, hash)));
        (bytes32 id1, uint8 s1) = keystore.validateSignature(account, hash, localAuth);
        assertEq(id1, ownerId);
        assertEq(s1, Scopes.OWNER);

        bytes memory mcAuth = _wrapMultichain(_buildK1Auth(ownerPk, keystore.replaySafeHash(account, 0, hash)));
        (bytes32 id2, uint8 s2) = keystore.validateSignature(account, hash, mcAuth);
        assertEq(id2, ownerId);
        assertEq(s2, Scopes.OWNER);
    }

    function test_validateSignature_success_atExactExpiryBoundary(
        uint256 ownerSeed,
        uint256 opSeed,
        uint48 expirySeed,
        bytes32 hash
    ) public {
        uint256 ownerPk = _boundK1Pk(ownerSeed);
        uint256 opPk = _boundK1Pk(opSeed);
        vm.assume(vm.addr(ownerPk) != vm.addr(opPk));

        (address account,) = _createK1Account(ownerPk);
        bytes32 opId = bytes32(uint256(uint160(vm.addr(opPk))));
        uint48 expiry = uint48(bound(uint256(expirySeed), block.timestamp + 1, uint256(type(uint48).max)));

        _authorizeActorWithExpiry(account, ownerPk, opId, k1Authenticator, Scopes.OPERATOR, expiry);
        vm.warp(expiry);

        bytes memory auth = _wrapLocal(_buildK1Auth(opPk, keystore.replaySafeHash(account, block.chainid, hash)));
        (bytes32 outId, uint8 outScope) = keystore.validateSignature(account, hash, auth);
        assertEq(outId, opId);
        assertEq(outScope, Scopes.OPERATOR);
    }

    function test_validateSignature_revert_emptyEnvelope(address account, bytes32 hash) public {
        vm.expectRevert(Keystore.EmptySignatureEnvelope.selector);
        keystore.validateSignature(account, hash, "");
    }

    function test_validateSignature_revert_unknownType(address account, uint8 sigTypeSeed, bytes32 hash) public {
        vm.expectRevert(abi.encodeWithSelector(Keystore.UnknownSignatureType.selector, uint8(0)));
        keystore.validateSignature(account, hash, abi.encodePacked(uint8(0)));

        uint8 sigType = uint8(bound(uint256(sigTypeSeed), 3, 255));
        vm.expectRevert(abi.encodeWithSelector(Keystore.UnknownSignatureType.selector, sigType));
        keystore.validateSignature(account, hash, abi.encodePacked(sigType));
    }

    // ══════════════════════════════════════════════
    //  getActorConfig / liveness views
    // ══════════════════════════════════════════════

    function test_getActorConfig_implicitEoaAndAfterRevoke(uint256 eoaSeed, bytes32 randomActorId) public {
        uint256 eoaPk = _boundK1Pk(eoaSeed);
        address eoa = vm.addr(eoaPk);
        bytes32 selfId = bytes32(uint256(uint160(eoa)));
        vm.assume(randomActorId != selfId);

        Keystore.ActorConfig memory selfCfg = keystore.getActorConfig(eoa, selfId);
        assertEq(selfCfg.authenticator, k1Authenticator);
        assertEq(selfCfg.scope, Scopes.OWNER);
        assertEq(selfCfg.expiry, 0);

        assertFalse(_isActor(eoa, randomActorId));

        _revokeActor(eoa, eoaPk, selfId);
        assertFalse(_isActor(eoa, selfId));
    }
}
