// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Keystore} from "../../../src/Keystore.sol";
import {Scopes} from "../../../src/libraries/Scopes.sol";
import {KeystoreTest} from "../../lib/KeystoreTest.sol";

contract ConstructorInitializer {
    constructor(Keystore keystore, Keystore.InitialActor[] memory actors) {
        keystore.initializeAccount(actors);
    }
}

contract ReinitializingConstructor {
    constructor(Keystore keystore, Keystore.InitialActor[] memory actors) {
        keystore.initializeAccount(actors);
        keystore.initializeAccount(actors);
    }
}

contract DeployedCaller {
    function callInitialize(Keystore keystore, Keystore.InitialActor[] calldata actors) external {
        keystore.initializeAccount(actors);
    }
}

/// @notice Unit tests for constructor-only {Keystore.initializeAccount}.
contract InitializeAccountTest is KeystoreTest {
    function _oneAdmin(address signer) internal view returns (Keystore.InitialActor[] memory actors) {
        actors = new Keystore.InitialActor[](1);
        actors[0] = Keystore.InitialActor({
            actorId: bytes32(uint256(uint160(signer))), authenticator: k1Authenticator, scope: Scopes.ADMIN
        });
    }

    // ── Reverts ──

    /// @notice A deployed contract (`msg.sender.code.length > 0`) cannot call initializeAccount.
    function test_initializeAccount_revert_deployedContract(uint256 pkSeed) public {
        address signer = vm.addr(_boundK1Pk(pkSeed));
        DeployedCaller caller = new DeployedCaller();

        vm.expectRevert(Keystore.AlreadyDeployed.selector);
        caller.callInitialize(keystore, _oneAdmin(signer));
    }

    /// @notice A bare EOA (`msg.sender == tx.origin`) cannot call initializeAccount (blocks phishing & operator escalation).
    function test_initializeAccount_revert_bareEoaOrigin(uint256 eoaSeed, uint256 attackerSeed) public {
        address eoa = vm.addr(_boundK1Pk(eoaSeed));
        address attacker = vm.addr(_boundK1Pk(attackerSeed));

        vm.prank(eoa, eoa);
        vm.expectRevert(Keystore.OnlyConstructor.selector);
        keystore.initializeAccount(_oneAdmin(attacker));
    }

    /// @notice Calling initializeAccount twice inside the same constructor reverts AlreadyInitialized.
    function test_initializeAccount_revert_doubleInitInConstructor(uint256 pkSeed) public {
        address signer = vm.addr(_boundK1Pk(pkSeed));

        vm.expectRevert(Keystore.AlreadyInitialized.selector);
        new ReinitializingConstructor(keystore, _oneAdmin(signer));
    }

    /// @notice An address already initialized via signed changes before deployment cannot be re-initialized in a constructor.
    function test_initializeAccount_revert_alreadyInitializedBeforeDeploy(uint256 pkSeed) public {
        uint256 pk = _boundK1Pk(pkSeed);
        address pre = vm.addr(pk);
        bytes32 other = bytes32(uint256(0xA1));

        // Pre-initialize `pre` via a signed batch (e.g., if somehow state existed).
        _applyLocal(pk, pre, _one(_authorizeUpdate(other, k1Authenticator, Scopes.OPERATOR, 0)));

        // Even if called from a codeless non-origin prank, AlreadyInitialized fires.
        vm.prank(pre, address(0x1234));
        vm.expectRevert(Keystore.AlreadyInitialized.selector);
        keystore.initializeAccount(_oneAdmin(pre));
    }

    function test_initializeAccount_revert_noInitialActors() public {
        vm.expectRevert(Keystore.NoInitialActors.selector);
        new ConstructorInitializer(keystore, new Keystore.InitialActor[](0));
    }

    function test_initializeAccount_revert_unsortedActors(bytes32 idA, bytes32 idB) public {
        vm.assume(idA != 0 && idB != 0 && idA != idB);
        bytes32 lo = idA < idB ? idA : idB;
        bytes32 hi = idA < idB ? idB : idA;

        Keystore.InitialActor[] memory actors = new Keystore.InitialActor[](2);
        actors[0] = Keystore.InitialActor({actorId: hi, authenticator: k1Authenticator, scope: Scopes.ADMIN});
        actors[1] = Keystore.InitialActor({actorId: lo, authenticator: k1Authenticator, scope: Scopes.ADMIN});

        vm.expectRevert(Keystore.ActorsNotSortedOrDuplicate.selector);
        new ConstructorInitializer(keystore, actors);
    }

    function test_initializeAccount_revert_duplicateActors(bytes32 id) public {
        vm.assume(id != 0);
        Keystore.InitialActor[] memory actors = new Keystore.InitialActor[](2);
        actors[0] = Keystore.InitialActor({actorId: id, authenticator: k1Authenticator, scope: Scopes.ADMIN});
        actors[1] = Keystore.InitialActor({actorId: id, authenticator: k1Authenticator, scope: Scopes.ADMIN});

        vm.expectRevert(Keystore.ActorsNotSortedOrDuplicate.selector);
        new ConstructorInitializer(keystore, actors);
    }

    function test_initializeAccount_revert_zeroActorId() public {
        Keystore.InitialActor[] memory actors = new Keystore.InitialActor[](1);
        actors[0] = Keystore.InitialActor({actorId: bytes32(0), authenticator: k1Authenticator, scope: Scopes.ADMIN});

        vm.expectRevert(Keystore.ActorsNotSortedOrDuplicate.selector);
        new ConstructorInitializer(keystore, actors);
    }

    function test_initializeAccount_revert_zeroAuthenticator(bytes32 id) public {
        vm.assume(id != 0);
        Keystore.InitialActor[] memory actors = new Keystore.InitialActor[](1);
        actors[0] = Keystore.InitialActor({actorId: id, authenticator: address(0), scope: Scopes.ADMIN});

        vm.expectRevert(Keystore.InvalidAuthenticator.selector);
        new ConstructorInitializer(keystore, actors);
    }

    function test_initializeAccount_revert_zeroScope(bytes32 id) public {
        vm.assume(id != 0);
        Keystore.InitialActor[] memory actors = new Keystore.InitialActor[](1);
        actors[0] = Keystore.InitialActor({actorId: id, authenticator: k1Authenticator, scope: 0});

        vm.expectRevert(Keystore.InvalidScope.selector);
        new ConstructorInitializer(keystore, actors);
    }

    // ── Happy paths ──

    /// @notice Constructor initialization writes actors, sets INITIALIZED | DEFAULT_EOA_REVOKED, leaves sequences at 0,
    ///         and emits AccountInitialized.
    function test_initializeAccount_success_setsActorsFlagsAndZeroSequences(uint256 pkSeed) public {
        uint256 pk = _boundK1Pk(pkSeed);
        address signer = vm.addr(pk);
        bytes32 actorId = bytes32(uint256(uint160(signer)));

        ConstructorInitializer account = new ConstructorInitializer(keystore, _oneAdmin(signer));

        Keystore.AccountState memory state = keystore.getAccountState(address(account));
        assertEq(state.localSequence, 0);
        assertEq(state.multichainSequence, 0);
        assertEq(state.flags, keystore.FLAG_INITIALIZED() | keystore.FLAG_DEFAULT_EOA_REVOKED());

        Keystore.ActorConfig memory cfg = keystore.getActorConfig(address(account), actorId);
        assertEq(cfg.authenticator, k1Authenticator);
        assertEq(cfg.scope, Scopes.ADMIN);
        assertEq(cfg.expiry, 0);

        // Self-actor is disabled because FLAG_DEFAULT_EOA_REVOKED is set.
        assertFalse(_isActor(address(account), bytes32(uint256(uint160(address(account))))));
    }

    /// @notice Multiple sorted actors with distinct scopes and authenticators are all installed cleanly.
    function test_initializeAccount_success_multipleActors(uint256 pk1Seed, uint256 p256Seed) public {
        address k1Signer = vm.addr(_boundK1Pk(pk1Seed));
        bytes32 id1 = bytes32(uint256(uint160(k1Signer)));
        bytes32 id2 = _p256ActorId(_boundP256Pk(p256Seed));
        vm.assume(id1 != id2);

        Keystore.InitialActor[] memory actors = new Keystore.InitialActor[](2);
        if (id1 < id2) {
            actors[0] = Keystore.InitialActor({actorId: id1, authenticator: k1Authenticator, scope: Scopes.ADMIN});
            actors[1] =
                Keystore.InitialActor({actorId: id2, authenticator: address(p256Authenticator), scope: Scopes.SPONSOR});
        } else {
            actors[0] =
                Keystore.InitialActor({actorId: id2, authenticator: address(p256Authenticator), scope: Scopes.SPONSOR});
            actors[1] = Keystore.InitialActor({actorId: id1, authenticator: k1Authenticator, scope: Scopes.ADMIN});
        }

        ConstructorInitializer account = new ConstructorInitializer(keystore, actors);

        assertEq(keystore.getActorConfig(address(account), id1).scope, Scopes.ADMIN);
        assertEq(keystore.getActorConfig(address(account), id2).scope, Scopes.SPONSOR);
        assertEq(keystore.getActorConfig(address(account), id2).authenticator, address(p256Authenticator));
    }
}
