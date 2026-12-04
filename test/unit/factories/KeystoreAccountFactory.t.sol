// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Keystore} from "../../../src/Keystore.sol";
import {DefaultAccount} from "../../../src/accounts/DefaultAccount.sol";
import {KeystoreAccountFactory} from "../../../src/factories/KeystoreAccountFactory.sol";
import {Scopes} from "../../../src/libraries/Scopes.sol";
import {KeystoreTest} from "../../lib/KeystoreTest.sol";

/// @notice Unit tests for the suggested external CREATE2 factory {KeystoreAccountFactory}.
contract KeystoreAccountFactoryTest is KeystoreTest {
    function _oneAdmin(address signer) internal view returns (Keystore.InitialActor[] memory actors) {
        actors = new Keystore.InitialActor[](1);
        actors[0] = Keystore.InitialActor({
            actorId: bytes32(uint256(uint160(signer))), authenticator: k1Authenticator, scope: Scopes.ADMIN
        });
    }

    /// @notice Deployed address matches computeAddress, contains exact 45-byte EIP-1167 bytecode, and initializes
    ///         Keystore actors atomically.
    function test_createAccount_deterministic45ByteEip1167Proxy(uint256 pkSeed, bytes32 salt) public {
        uint256 pk = _boundK1Pk(pkSeed);
        address signer = vm.addr(pk);
        Keystore.InitialActor[] memory actors = _oneAdmin(signer);

        address predicted = factory.computeAddress(salt, defaultAccountImplementation, actors);
        assertEq(predicted.code.length, 0);

        vm.expectEmit(true, true, false, true, address(factory));
        emit KeystoreAccountFactory.AccountCreated(predicted, defaultAccountImplementation, salt);
        address deployed = factory.createAccount(salt, defaultAccountImplementation, actors);

        assertEq(deployed, predicted);
        assertEq(deployed.code.length, 45);
        assertEq(deployed.code, _computeERC1167Bytecode(defaultAccountImplementation));

        // Keystore actors & flags initialized cleanly.
        Keystore.AccountState memory st = keystore.getAccountState(deployed);
        assertEq(st.localSequence, 0);
        assertEq(st.multichainSequence, 0);
        assertEq(st.flags, keystore.FLAG_INITIALIZED() | keystore.FLAG_DEFAULT_EOA_REVOKED());
        assertEq(keystore.getActorConfig(deployed, actors[0].actorId).scope, Scopes.ADMIN);
    }

    /// @notice Idempotent: calling createAccount again after deployment (or front-run) returns the same address cleanly.
    function test_createAccount_idempotent(uint256 pkSeed, bytes32 salt) public {
        address signer = vm.addr(_boundK1Pk(pkSeed));
        Keystore.InitialActor[] memory actors = _oneAdmin(signer);

        address first = factory.createAccount(salt, defaultAccountImplementation, actors);
        address second = factory.createAccount(salt, defaultAccountImplementation, actors);
        assertEq(first, second);
    }

    /// @notice Counterfactual address cryptographically commits to userSalt, implementation, and initialActors.
    function test_computeAddress_bindsAllInputs(uint256 pk1Seed, uint256 pk2Seed, bytes32 salt1, bytes32 salt2)
        public
        view
    {
        address s1 = vm.addr(_boundK1Pk(pk1Seed));
        address s2 = vm.addr(_boundK1Pk(pk2Seed));
        vm.assume(s1 != s2 && salt1 != salt2);

        address a1 = factory.computeAddress(salt1, defaultAccountImplementation, _oneAdmin(s1));
        address diffSalt = factory.computeAddress(salt2, defaultAccountImplementation, _oneAdmin(s1));
        address diffActors = factory.computeAddress(salt1, defaultAccountImplementation, _oneAdmin(s2));
        address diffImpl = factory.computeAddress(salt1, address(0x1234), _oneAdmin(s1));

        assertTrue(a1 != diffSalt);
        assertTrue(a1 != diffActors);
        assertTrue(a1 != diffImpl);
    }

    /// @notice End-to-end: deployed proxy forwards ERC-1271 and execute calls to DefaultAccount.
    function test_createAccount_endToEndWithDefaultAccount(uint256 pkSeed, bytes32 hash) public {
        uint256 pk = _boundK1Pk(pkSeed);
        address account = factory.createAccount(bytes32(0), defaultAccountImplementation, _oneAdmin(vm.addr(pk)));

        bytes memory sig = _wrapLocal(_buildK1Auth(pk, keystore.replaySafeHash(account, block.chainid, hash)));
        assertEq(DefaultAccount(payable(account)).isValidSignature(hash, sig), bytes4(0x1626ba7e));
    }

    // ── Validation reverts ──

    function test_revert_zeroImplementation(uint256 pkSeed) public {
        Keystore.InitialActor[] memory actors = _oneAdmin(vm.addr(_boundK1Pk(pkSeed)));

        vm.expectRevert(KeystoreAccountFactory.ZeroImplementation.selector);
        factory.createAccount(bytes32(0), address(0), actors);

        vm.expectRevert(KeystoreAccountFactory.ZeroImplementation.selector);
        factory.computeAddress(bytes32(0), address(0), actors);
    }

    function test_revert_noInitialActors() public {
        Keystore.InitialActor[] memory empty = new Keystore.InitialActor[](0);
        vm.expectRevert(KeystoreAccountFactory.NoInitialActors.selector);
        factory.createAccount(bytes32(0), defaultAccountImplementation, empty);
    }

    function test_revert_unsortedActors() public {
        Keystore.InitialActor[] memory actors = new Keystore.InitialActor[](2);
        actors[0] =
            Keystore.InitialActor({actorId: bytes32(uint256(2)), authenticator: k1Authenticator, scope: Scopes.ADMIN});
        actors[1] =
            Keystore.InitialActor({actorId: bytes32(uint256(1)), authenticator: k1Authenticator, scope: Scopes.ADMIN});

        vm.expectRevert(KeystoreAccountFactory.ActorsNotSortedOrDuplicate.selector);
        factory.createAccount(bytes32(0), defaultAccountImplementation, actors);
    }

    function test_revert_invalidAuthenticator() public {
        Keystore.InitialActor[] memory actors = new Keystore.InitialActor[](1);
        actors[0] =
            Keystore.InitialActor({actorId: bytes32(uint256(1)), authenticator: address(0), scope: Scopes.ADMIN});

        vm.expectRevert(KeystoreAccountFactory.InvalidAuthenticator.selector);
        factory.createAccount(bytes32(0), defaultAccountImplementation, actors);
    }

    function test_revert_invalidScope() public {
        Keystore.InitialActor[] memory actors = new Keystore.InitialActor[](1);
        actors[0] = Keystore.InitialActor({actorId: bytes32(uint256(1)), authenticator: k1Authenticator, scope: 0});

        vm.expectRevert(KeystoreAccountFactory.InvalidScope.selector);
        factory.createAccount(bytes32(0), defaultAccountImplementation, actors);
    }
}
