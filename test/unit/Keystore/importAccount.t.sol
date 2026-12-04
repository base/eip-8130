// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Keystore} from "../../../src/Keystore.sol";
import {Scopes} from "../../../src/libraries/Scopes.sol";
import {KeystoreTest} from "../../lib/KeystoreTest.sol";

// keccak256("EIP8130.importDigest")
bytes32 constant IMPORT_DIGEST_TSLOT = 0xb5bf2f05f2eb384fc0dbef99ba1dcfe1b125d5d451d767b1289cf0464eca78c5;

contract ActorStore {
    Keystore.InitialActor[] internal _actors;

    constructor(Keystore.InitialActor[] memory actors) {
        for (uint256 i; i < actors.length; i++) {
            _actors.push(actors[i]);
        }
    }

    function initialActors() public view returns (Keystore.InitialActor[] memory) {
        return _actors;
    }
}

contract ImportableWallet is ActorStore {
    Keystore public immutable KEYSTORE;
    address public immutable owner;

    error NotOwner();

    constructor(Keystore keystore_, address owner_, Keystore.InitialActor[] memory actors) ActorStore(actors) {
        KEYSTORE = keystore_;
        owner = owner_;
    }

    function importToKeystore() external {
        if (msg.sender != owner) revert NotOwner();
        Keystore.InitialActor[] memory actors = initialActors();
        bytes32 digest = KEYSTORE.computeImportDigest(address(this), actors);
        assembly {
            tstore(IMPORT_DIGEST_TSLOT, digest)
        }
        KEYSTORE.importAccount();
        assembly {
            tstore(IMPORT_DIGEST_TSLOT, 0)
        }
    }

    function execute(address target, uint256 value, bytes calldata data) external payable returns (bytes memory) {
        if (msg.sender != owner) revert NotOwner();
        (bool success, bytes memory result) = target.call{value: value}(data);
        if (!success) {
            assembly ("memory-safe") {
                revert(add(result, 0x20), mload(result))
            }
        }
        return result;
    }

    function confirmKeystoreImport() external view returns (bytes32 digest, Keystore.InitialActor[] memory actors) {
        actors = initialActors();
        assembly {
            digest := tload(IMPORT_DIGEST_TSLOT)
        }
        if (msg.sender != address(KEYSTORE) || digest == 0) return (bytes32(0), actors);
    }
}

contract DelegatedImportWallet {
    Keystore public immutable KEYSTORE;

    constructor(Keystore keystore_) {
        KEYSTORE = keystore_;
    }

    function confirmKeystoreImport() external view returns (bytes32 digest, Keystore.InitialActor[] memory actors) {
        actors = new Keystore.InitialActor[](1);
        actors[0] = Keystore.InitialActor({
            actorId: bytes32(uint256(uint160(address(this)))),
            authenticator: KEYSTORE.K1_AUTHENTICATOR(),
            scope: Scopes.ADMIN
        });
        if (msg.sender != address(KEYSTORE)) return (bytes32(0), actors);
        digest = KEYSTORE.computeImportDigest(address(this), actors);
    }
}

contract StatelessImportWallet is ActorStore {
    Keystore public immutable KEYSTORE;

    constructor(Keystore keystore_, Keystore.InitialActor[] memory actors) ActorStore(actors) {
        KEYSTORE = keystore_;
    }

    function importToKeystore() external {
        KEYSTORE.importAccount();
    }

    function confirmKeystoreImport() external view returns (bytes32 digest, Keystore.InitialActor[] memory actors) {
        actors = initialActors();
        if (msg.sender != address(KEYSTORE)) return (bytes32(0), actors);
        digest = KEYSTORE.computeImportDigest(address(this), actors);
    }
}

contract EmptyImportActorsWallet {
    function confirmKeystoreImport() external pure returns (bytes32, Keystore.InitialActor[] memory actors) {
        return (bytes32(0), actors);
    }
}

contract PlainWallet {
    function isValidSignature(bytes32, bytes calldata) external pure returns (bytes4) {
        return 0x1626ba7e;
    }
}

contract RevertingConfirmWallet is ActorStore {
    constructor(Keystore.InitialActor[] memory actors) ActorStore(actors) {}

    function confirmKeystoreImport() external pure returns (bytes32, Keystore.InitialActor[] memory) {
        revert("no");
    }
}

contract MismatchDigestWallet is ActorStore {
    constructor(Keystore.InitialActor[] memory actors) ActorStore(actors) {}

    function confirmKeystoreImport() external view returns (bytes32, Keystore.InitialActor[] memory actors) {
        return (keccak256("other"), initialActors());
    }
}

contract ConstructorImporter {
    constructor(Keystore keystore) {
        keystore.importAccount();
    }
}

/// @notice Branch-complete, fuzzed test suite for {Keystore.importAccount}.
contract ImportAccountTest is KeystoreTest {
    bytes32 constant ACTOR_INITIALIZATION_TYPEHASH = keccak256(
        "ActorInitialization(bytes32 accountId,InitialActor[] initialActors)InitialActor(bytes32 actorId,address authenticator,uint8 scope)"
    );
    bytes32 constant INITIAL_ACTOR_TYPEHASH =
        keccak256("InitialActor(bytes32 actorId,address authenticator,uint8 scope)");

    function _computeImportDigest(address account, Keystore.InitialActor[] memory initialActors)
        internal
        pure
        returns (bytes32)
    {
        bytes32[] memory actorHashes = new bytes32[](initialActors.length);
        for (uint256 i; i < initialActors.length; i++) {
            actorHashes[i] = keccak256(
                abi.encode(
                    INITIAL_ACTOR_TYPEHASH,
                    initialActors[i].actorId,
                    initialActors[i].authenticator,
                    initialActors[i].scope
                )
            );
        }
        return keccak256(
            abi.encode(
                ACTOR_INITIALIZATION_TYPEHASH,
                bytes32(uint256(uint160(account))),
                keccak256(abi.encodePacked(actorHashes))
            )
        );
    }

    function _singleAdmin(address signer) internal view returns (Keystore.InitialActor[] memory actors) {
        actors = new Keystore.InitialActor[](1);
        actors[0] = Keystore.InitialActor({
            actorId: bytes32(uint256(uint160(signer))), authenticator: k1Authenticator, scope: Scopes.ADMIN
        });
    }

    function _ascendingK1Actors(uint256 count, uint256 base)
        internal
        view
        returns (Keystore.InitialActor[] memory actors)
    {
        actors = new Keystore.InitialActor[](count);
        for (uint256 i; i < count; i++) {
            actors[i] = Keystore.InitialActor({
                actorId: bytes32(uint256(uint160(address(uint160(base + i))))),
                authenticator: k1Authenticator,
                scope: Scopes.ADMIN
            });
        }
    }

    function _importAs(address account) internal {
        vm.prank(account);
        keystore.importAccount();
    }

    function _assertUnimported(address account) internal view {
        Keystore.AccountState memory st = keystore.getAccountState(account);
        assertEq(st.flags & keystore.FLAG_INITIALIZED(), 0);
        assertEq(st.localSequence, 0);
        assertEq(st.multichainSequence, 0);
    }

    // ── Reverts ──

    function test_importAccount_revert_alreadyInitialized_createdAccount(uint256 pkSeed) public {
        (address account,) = _createK1Account(_boundK1Pk(pkSeed));
        vm.expectRevert(Keystore.AlreadyInitialized.selector);
        _importAs(account);
    }

    function test_importAccount_revert_reimport(uint256 ownerSeed) public {
        address owner = vm.addr(_boundK1Pk(ownerSeed));
        ImportableWallet wallet = new ImportableWallet(keystore, owner, _singleAdmin(owner));

        vm.prank(owner);
        wallet.importToKeystore();

        vm.expectRevert(Keystore.AlreadyInitialized.selector);
        vm.prank(owner);
        wallet.importToKeystore();
    }

    function test_importAccount_revert_afterMultichainChange(uint256 eoaSeed, uint256 deviceSeed) public {
        uint256 eoaPk = _boundK1Pk(eoaSeed);
        address eoa = vm.addr(eoaPk);
        address device = vm.addr(_boundK1Pk(deviceSeed));
        vm.assume(eoa != device);

        _applyMultichain(
            eoaPk, eoa, _one(_authorizeUpdate(bytes32(uint256(uint160(device))), k1Authenticator, Scopes.ADMIN, 0))
        );

        vm.expectRevert(Keystore.AlreadyInitialized.selector);
        _importAs(eoa);
    }

    function test_importAccount_revert_noCode(uint256 accountSeed) public {
        address account = vm.addr(_boundK1Pk(accountSeed));
        vm.expectRevert();
        _importAs(account);
        _assertUnimported(account);
    }

    function test_importAccount_revert_fromConstructor() public {
        vm.expectRevert();
        new ConstructorImporter(keystore);
    }

    function test_importAccount_revert_noInitialActors() public {
        EmptyImportActorsWallet wallet = new EmptyImportActorsWallet();
        vm.expectRevert(Keystore.NoInitialActors.selector);
        _importAs(address(wallet));
    }

    function test_importAccount_revert_missingConfirm() public {
        PlainWallet wallet = new PlainWallet();
        vm.expectRevert();
        _importAs(address(wallet));
    }

    function test_importAccount_revert_unsortedActors(bytes32 idA, bytes32 idB) public {
        vm.assume(idA != 0 && idB != 0 && idA != idB);
        bytes32 lo = idA < idB ? idA : idB;
        bytes32 hi = idA < idB ? idB : idA;

        Keystore.InitialActor[] memory actors = new Keystore.InitialActor[](2);
        actors[0] = Keystore.InitialActor({actorId: hi, authenticator: k1Authenticator, scope: Scopes.ADMIN});
        actors[1] = Keystore.InitialActor({actorId: lo, authenticator: k1Authenticator, scope: Scopes.ADMIN});

        ImportableWallet wallet = new ImportableWallet(keystore, vm.addr(1), actors);
        vm.expectRevert(Keystore.ActorsNotSortedOrDuplicate.selector);
        _importAs(address(wallet));
    }

    function test_importAccount_revert_zeroScope(bytes32 actorId) public {
        vm.assume(actorId != 0);
        Keystore.InitialActor[] memory actors = new Keystore.InitialActor[](1);
        actors[0] = Keystore.InitialActor({actorId: actorId, authenticator: k1Authenticator, scope: 0});

        ImportableWallet wallet = new ImportableWallet(keystore, vm.addr(1), actors);
        vm.expectRevert(Keystore.InvalidScope.selector);
        _importAs(address(wallet));
    }

    function test_importAccount_revert_zeroAuthenticator(bytes32 actorId) public {
        vm.assume(actorId != 0);
        Keystore.InitialActor[] memory actors = new Keystore.InitialActor[](1);
        actors[0] = Keystore.InitialActor({actorId: actorId, authenticator: address(0), scope: Scopes.ADMIN});

        ImportableWallet wallet = new ImportableWallet(keystore, vm.addr(1), actors);
        vm.expectRevert(Keystore.InvalidAuthenticator.selector);
        _importAs(address(wallet));
    }

    function test_importAccount_revert_revertingConfirm(uint256 ownerSeed) public {
        RevertingConfirmWallet wallet = new RevertingConfirmWallet(_singleAdmin(vm.addr(_boundK1Pk(ownerSeed))));
        vm.expectRevert(Keystore.ImportNotConfirmed.selector);
        _importAs(address(wallet));
    }

    function test_importAccount_revert_digestMismatch(uint256 ownerSeed) public {
        MismatchDigestWallet wallet = new MismatchDigestWallet(_singleAdmin(vm.addr(_boundK1Pk(ownerSeed))));
        vm.expectRevert(Keystore.ImportNotConfirmed.selector);
        _importAs(address(wallet));
    }

    function test_importAccount_revert_noTransientHandshake(uint256 ownerSeed) public {
        address owner = vm.addr(_boundK1Pk(ownerSeed));
        ImportableWallet wallet = new ImportableWallet(keystore, owner, _singleAdmin(owner));
        vm.expectRevert(Keystore.ImportNotConfirmed.selector);
        _importAs(address(wallet));
    }

    // ── Happy paths ──

    function test_computeImportDigest_matchesIndependentHash(uint256 ownerSeed) public view {
        uint256 ownerPk = _boundK1Pk(ownerSeed);
        address account = address(uint160(uint256(keccak256(abi.encode(ownerPk)))));
        Keystore.InitialActor[] memory actors = _singleAdmin(vm.addr(ownerPk));

        assertEq(keystore.computeImportDigest(account, actors), _computeImportDigest(account, actors));
    }

    function test_importAccount_success_transientSetsFlagsAndZeroSequences(uint256 ownerSeed) public {
        address owner = vm.addr(_boundK1Pk(ownerSeed));
        ImportableWallet wallet = new ImportableWallet(keystore, owner, _singleAdmin(owner));

        vm.expectEmit(true, false, false, true, address(keystore));
        emit Keystore.AccountImported(address(wallet));
        vm.prank(owner);
        wallet.importToKeystore();

        Keystore.AccountState memory st = keystore.getAccountState(address(wallet));
        assertEq(st.localSequence, 0);
        assertEq(st.multichainSequence, 0);
        assertEq(st.flags, keystore.FLAG_INITIALIZED() | keystore.FLAG_DEFAULT_EOA_REVOKED());
        assertTrue(_isActor(address(wallet), bytes32(uint256(uint160(owner)))));
        assertFalse(_isActor(address(wallet), bytes32(uint256(uint160(address(wallet))))));
    }

    function test_importAccount_success_stateless(uint256 ownerSeed) public {
        address owner = vm.addr(_boundK1Pk(ownerSeed));
        StatelessImportWallet wallet = new StatelessImportWallet(keystore, _singleAdmin(owner));
        wallet.importToKeystore();

        assertTrue(_isActor(address(wallet), bytes32(uint256(uint160(owner)))));
    }

    /// @notice Even when a 7702-delegated EOA imports its own self-actorId as K1_AUTHENTICATOR, FLAG_DEFAULT_EOA_REVOKED
    ///         stays permanently set (retiring legacy EOA tx types) while the self key lives explicitly in `_actors`.
    function test_importAccount_success_7702_selfImportStillSetsDefaultEoaRevoked(uint256 eoaSeed) public {
        uint256 eoaPk = _boundK1Pk(eoaSeed);
        address eoa = vm.addr(eoaPk);

        DelegatedImportWallet impl = new DelegatedImportWallet(keystore);
        vm.etch(eoa, abi.encodePacked(hex"ef0100", address(impl)));

        _importAs(eoa);

        Keystore.AccountState memory st = keystore.getAccountState(eoa);
        assertEq(st.localSequence, 0);
        assertEq(st.multichainSequence, 0);
        assertEq(st.flags, keystore.FLAG_INITIALIZED() | keystore.FLAG_DEFAULT_EOA_REVOKED());

        bytes32 selfId = bytes32(uint256(uint160(eoa)));
        Keystore.ActorConfig memory selfCfg = keystore.getActorConfig(eoa, selfId);
        assertEq(selfCfg.authenticator, k1Authenticator);
        assertEq(selfCfg.scope, Scopes.ADMIN);
    }

    function test_importAccount_success_multipleActors(uint256 countSeed, uint256 baseSeed) public {
        uint256 count = bound(countSeed, 1, 8);
        uint256 base = bound(baseSeed, 1000, type(uint32).max);

        Keystore.InitialActor[] memory actors = _ascendingK1Actors(count, base);
        address owner = vm.addr(_boundK1Pk(base));
        ImportableWallet wallet = new ImportableWallet(keystore, owner, actors);

        vm.prank(owner);
        wallet.importToKeystore();

        for (uint256 i; i < count; i++) {
            Keystore.ActorConfig memory cfg = keystore.getActorConfig(address(wallet), actors[i].actorId);
            assertEq(cfg.authenticator, k1Authenticator);
            assertEq(cfg.scope, Scopes.ADMIN);
            assertEq(cfg.expiry, 0);
        }
    }
}
