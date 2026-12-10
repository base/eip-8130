// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Test} from "forge-std/Test.sol";

import {Base64} from "openzeppelin/utils/Base64.sol";
import {Math} from "openzeppelin/utils/math/Math.sol";
import {P256} from "openzeppelin/utils/cryptography/P256.sol";
import {WebAuthn} from "openzeppelin/utils/cryptography/WebAuthn.sol";

import {Keystore} from "../../src/Keystore.sol";
import {DefaultAccount} from "../../src/accounts/DefaultAccount.sol";
import {DelegateAuthenticator} from "../../src/authenticators/DelegateAuthenticator.sol";
import {P256Authenticator} from "../../src/authenticators/P256Authenticator.sol";
import {ThresholdAuthenticator} from "../../src/authenticators/ThresholdAuthenticator.sol";
import {WebAuthnAuthenticator} from "../../src/authenticators/WebAuthnAuthenticator.sol";
import {KeystoreAccountFactory} from "../../src/factories/KeystoreAccountFactory.sol";
import {IAuthenticator} from "../../src/interfaces/IAuthenticator.sol";
import {Scopes} from "../../src/libraries/Scopes.sol";
import {KeystoreHarness} from "./KeystoreHarness.sol";

contract KeystoreTest is Test {
    Keystore public keystore;
    address public k1Authenticator;
    IAuthenticator public p256Authenticator;
    IAuthenticator public webAuthnAuthenticator;
    DelegateAuthenticator public delegateAuthenticator;
    ThresholdAuthenticator public thresholdAuthenticator;
    KeystoreAccountFactory public factory;
    address public defaultAccountImplementation;

    /// @dev Test EntryPoint address used in import tests.
    address public constant ENTRY_POINT = address(0xEEEE);

    function setUp() public virtual {
        keystore = new KeystoreHarness();
        k1Authenticator = keystore.K1_AUTHENTICATOR();
        p256Authenticator = IAuthenticator(new P256Authenticator());
        webAuthnAuthenticator = IAuthenticator(new WebAuthnAuthenticator());
        delegateAuthenticator = new DelegateAuthenticator(address(keystore));
        thresholdAuthenticator = new ThresholdAuthenticator(address(delegateAuthenticator));
        factory = new KeystoreAccountFactory(address(keystore));
        defaultAccountImplementation = address(new DefaultAccount(address(keystore)));
    }

    // ── Actor liveness helper ──

    function _isActor(address account, bytes32 actorId) internal view returns (bool) {
        return keystore.getActorConfig(account, actorId).authenticator != address(0);
    }

    // ── Policy grant helper (a zero-scope Keystore actor signed by the account's owner key) ──

    /// @dev Owner key of each account created through {_createK1AccountWithSalt}.
    mapping(address account => uint256 pk) internal _ownerPk;

    function _installGrant(address account, address caller, DefaultAccount.PolicyGrant memory grant, uint48 expiry)
        internal
        returns (bytes32 grantId)
    {
        Keystore.ActorUpdate memory u = DefaultAccount(payable(account)).grantActorUpdate(caller, grant, expiry);
        _applyLocal(_ownerPk[account], account, _one(u));
        grantId = u.actorId;
    }

    // ── EIP-7702 / EIP-7851 delegation helpers ──

    function _delegate(address eoa, address target) internal {
        vm.etch(eoa, abi.encodePacked(hex"ef0100", target));
    }

    /// @dev EIP-7851 ECDSA-disabled delegation (`SETSELFDELEGATE` result). The test EVM rejects `0xef0101` code, so the
    ///      Keystore harness simulates the designator; execution through `target` is not needed by these tests.
    function _disableEcdsa(address eoa, address target) internal {
        target;
        KeystoreHarness(address(keystore)).simulateCode(eoa, 23, 0xef0101);
    }

    // ── Bytecode helpers ──

    function _computeERC1167Bytecode(address implementation) internal pure returns (bytes memory) {
        return abi.encodePacked(hex"363d3d373d3d3d363d73", implementation, hex"5af43d82803e903d91602b57fd5bf3");
    }

    // ── Account creation helpers (via suggested external CREATE2 factory) ──

    function _createK1Account(uint256 pk) internal returns (address account, bytes32 actorId) {
        return _createK1AccountWithSalt(pk, bytes32(0));
    }

    function _createK1AccountWithSalt(uint256 pk, bytes32 salt) internal returns (address account, bytes32 actorId) {
        address signer = vm.addr(pk);
        actorId = bytes32(uint256(uint160(signer)));

        Keystore.InitialActor[] memory actors = new Keystore.InitialActor[](1);
        actors[0] =
            Keystore.InitialActor({actorId: actorId, authenticator: k1Authenticator, expiry: 0, scope: Scopes.OWNER});

        account = factory.createAccount(salt, defaultAccountImplementation, actors);
        _ownerPk[account] = pk;
    }

    // ── K1 signature helpers ──

    function _signDigest(uint256 pk, bytes32 digest) internal pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, digest);
        return abi.encodePacked(r, s, v);
    }

    function _buildK1Auth(uint256 pk, bytes32 digest) internal view returns (bytes memory) {
        return abi.encodePacked(k1Authenticator, _signDigest(pk, digest));
    }

    function _wrapLocal(bytes memory inner) internal pure returns (bytes memory) {
        return abi.encodePacked(bytes1(0x01), inner);
    }

    function _wrapMultichain(bytes memory inner) internal pure returns (bytes memory) {
        return abi.encodePacked(bytes1(0x02), inner);
    }

    // ── Sequence helpers ──

    function _localSeq(address account) internal view returns (uint64) {
        return keystore.getAccountState(account).localSequence;
    }

    function _multichainSeq(address account) internal view returns (uint64) {
        return keystore.getAccountState(account).multichainSequence;
    }

    // ── ActorUpdate builders ──

    function _authorizeUpdate(bytes32 actorId, address auth, uint8 scope, uint48 expiry)
        internal
        pure
        returns (Keystore.ActorUpdate memory)
    {
        return Keystore.ActorUpdate({actorId: actorId, authenticator: auth, expiry: expiry, scope: scope});
    }

    function _revokeUpdate(bytes32 actorId) internal pure returns (Keystore.ActorUpdate memory) {
        return Keystore.ActorUpdate({actorId: actorId, authenticator: address(0), expiry: 0, scope: 0});
    }

    function _one(Keystore.ActorUpdate memory u) internal pure returns (Keystore.ActorUpdate[] memory arr) {
        arr = new Keystore.ActorUpdate[](1);
        arr[0] = u;
    }

    // ── Signed batch construction (K1) ──

    function _signBatch(
        uint256 pk,
        address account,
        Keystore.AccountChangeChannel channel,
        uint64 sequence,
        Keystore.ActorUpdate[] memory updates
    ) internal view returns (Keystore.SignedAccountChanges memory) {
        bytes32 digest = keystore.changesDigest(account, channel, sequence, updates);
        return Keystore.SignedAccountChanges({
            channel: channel, sequence: sequence, updates: updates, signature: _buildK1Auth(pk, digest)
        });
    }

    function _localBatch(uint256 pk, address account, Keystore.ActorUpdate[] memory updates)
        internal
        view
        returns (Keystore.SignedAccountChanges memory)
    {
        return _signBatch(pk, account, Keystore.AccountChangeChannel.Local, _localSeq(account), updates);
    }

    function _multichainBatch(uint256 pk, address account, Keystore.ActorUpdate[] memory updates)
        internal
        view
        returns (Keystore.SignedAccountChanges memory)
    {
        return _signBatch(pk, account, Keystore.AccountChangeChannel.Multichain, _multichainSeq(account), updates);
    }

    function _applyLocal(uint256 pk, address account, Keystore.ActorUpdate[] memory updates) internal {
        keystore.applySignedAccountChanges(account, _localBatch(pk, account, updates));
    }

    function _applyMultichain(uint256 pk, address account, Keystore.ActorUpdate[] memory updates) internal {
        keystore.applySignedAccountChanges(account, _multichainBatch(pk, account, updates));
    }

    // ── Convenience actor helpers ──

    function _authorizeActor(address account, uint256 pk, bytes32 actorId, address authenticator) internal {
        _authorizeActorWithScope(account, pk, actorId, authenticator, Scopes.OWNER);
    }

    function _authorizeActorWithScope(address account, uint256 pk, bytes32 actorId, address authenticator, uint8 scope)
        internal
    {
        _applyLocal(pk, account, _one(_authorizeUpdate(actorId, authenticator, scope, 0)));
    }

    function _authorizeActorWithExpiry(
        address account,
        uint256 pk,
        bytes32 actorId,
        address authenticator,
        uint8 scope,
        uint48 expiry
    ) internal {
        _applyLocal(pk, account, _one(_authorizeUpdate(actorId, authenticator, scope, expiry)));
    }

    function _revokeActor(address account, uint256 pk, bytes32 actorId) internal {
        _applyLocal(pk, account, _one(_revokeUpdate(actorId)));
    }

    // ── Direct AccountState storage helpers (for saturation edge cases) ──
    //
    // Storage layout of Keystore:
    //   slot 0: mapping(bytes32 actorId => mapping(address account => ActorConfig)) _actors
    //   slot 1: mapping(address account => AccountState) _accountState
    //   AccountState packs: multichainSequence (bits 0..63) || localSequence (bits 64..127) || flags (bits 128..135)

    function _accountStateSlot(address account) internal pure returns (bytes32) {
        return keccak256(abi.encode(account, uint256(1)));
    }

    function _actorSlot(bytes32 actorId, address account) internal pure returns (bytes32) {
        return keccak256(abi.encode(account, keccak256(abi.encode(actorId, uint256(0)))));
    }

    /// @dev Stored ActorConfig word: authenticator (bits 0..159) | expiry (bits 160..207) | scope (bits 208..215).
    function _actorWord(address authenticator, uint48 expiry, uint8 scope) internal pure returns (bytes32) {
        return bytes32(uint256(uint160(authenticator)) | (uint256(expiry) << 160) | (uint256(scope) << 208));
    }

    function _forceLocalSequence(address account, uint64 seq) internal {
        bytes32 slot = _accountStateSlot(account);
        uint256 cur = uint256(vm.load(address(keystore), slot));
        uint256 mask = ~(uint256(type(uint64).max) << 64);
        vm.store(address(keystore), slot, bytes32((cur & mask) | (uint256(seq) << 64)));
    }

    function _forceMultichainSequence(address account, uint64 seq) internal {
        bytes32 slot = _accountStateSlot(account);
        uint256 cur = uint256(vm.load(address(keystore), slot));
        uint256 mask = ~uint256(type(uint64).max);
        vm.store(address(keystore), slot, bytes32((cur & mask) | uint256(seq)));
    }

    // ── Fuzzed key bounding ──

    function _boundK1Pk(uint256 seed) internal pure returns (uint256) {
        return bound(seed, 1, SECP256K1_ORDER - 1);
    }

    function _boundP256Pk(uint256 seed) internal pure returns (uint256) {
        return bound(seed, 1, P256.N - 1);
    }

    // ── P-256 helpers ──

    function _p256PubKey(uint256 pk) internal view returns (bytes32 x, bytes32 y) {
        (uint256 ux, uint256 uy) = vm.publicKeyP256(pk);
        (x, y) = (bytes32(ux), bytes32(uy));
    }

    function _p256ActorId(uint256 pk) internal view returns (bytes32) {
        (bytes32 x, bytes32 y) = _p256PubKey(pk);
        return keccak256(abi.encodePacked(x, y));
    }

    function _p256SignData(uint256 pk, bytes32 hash) internal view returns (bytes memory) {
        (bytes32 x, bytes32 y) = _p256PubKey(pk);
        (bytes32 r, bytes32 s) = vm.signP256(pk, hash);
        s = bytes32(Math.min(uint256(s), P256.N - uint256(s)));
        return abi.encodePacked(r, s, x, y, uint8(0));
    }

    function _p256SignDataHighS(uint256 pk, bytes32 hash) internal view returns (bytes memory) {
        (bytes32 x, bytes32 y) = _p256PubKey(pk);
        (bytes32 r, bytes32 s) = vm.signP256(pk, hash);
        uint256 lowS = Math.min(uint256(s), P256.N - uint256(s));
        return abi.encodePacked(r, bytes32(P256.N - lowS), x, y, uint8(0));
    }

    // ── WebAuthn helpers ──

    function _webauthnAuthenticatorData(bytes1 flags) internal pure returns (bytes memory) {
        return abi.encodePacked(bytes32(0), flags, bytes4(0));
    }

    function _webauthnClientDataJSON(bytes memory challenge) internal pure returns (string memory) {
        return string.concat('{"type":"webauthn.get","challenge":"', Base64.encodeURL(challenge), '"}');
    }

    function _webauthnSignData(uint256 pk, bytes32 hash) internal view returns (bytes memory) {
        return _webauthnSignData(pk, hash, WebAuthn.AUTH_DATA_FLAGS_UP);
    }

    function _webauthnSignData(uint256 pk, bytes32 hash, bytes1 flags) internal view returns (bytes memory) {
        (bytes32 x, bytes32 y) = _p256PubKey(pk);
        bytes memory authenticatorData = _webauthnAuthenticatorData(flags);
        string memory clientDataJSON = _webauthnClientDataJSON(abi.encode(hash));

        bytes32 msgHash = sha256(abi.encodePacked(authenticatorData, sha256(bytes(clientDataJSON))));
        (bytes32 r, bytes32 s) = vm.signP256(pk, msgHash);
        s = bytes32(Math.min(uint256(s), P256.N - uint256(s)));

        WebAuthn.WebAuthnAuth memory auth = WebAuthn.WebAuthnAuth({
            r: r,
            s: s,
            challengeIndex: 23,
            typeIndex: 1,
            authenticatorData: authenticatorData,
            clientDataJSON: clientDataJSON
        });
        return abi.encode(auth, x, y);
    }
}
