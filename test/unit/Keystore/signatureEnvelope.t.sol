// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Keystore} from "../../../src/Keystore.sol";
import {KeystoreTest} from "../../lib/KeystoreTest.sol";

/// @notice Scoping of the Keystore signature envelope to the account and chain (validateSignature / replaySafeHash).
contract SignatureEnvelopeTest is KeystoreTest {
    uint256 constant OWNER_PK = 0xA11CE;

    function test_validateSignature_requiresAccountScopedDigest() public {
        (address account,) = _createK1AccountWithSalt(OWNER_PK, bytes32(uint256(1)));
        bytes32 appHash = keccak256("hello world");

        vm.expectRevert();
        keystore.validateSignature(account, appHash, _wrapLocal(_buildK1Auth(OWNER_PK, appHash)));

        bytes memory signable =
            _wrapLocal(_buildK1Auth(OWNER_PK, keystore.replaySafeHash(account, block.chainid, appHash)));
        (bytes32 actorId,) = keystore.validateSignature(account, appHash, signable);
        assertEq(actorId, bytes32(uint256(uint160(vm.addr(OWNER_PK)))));
    }

    function test_validateSignature_blocksCrossAccountReplay() public {
        (address accountA,) = _createK1AccountWithSalt(OWNER_PK, bytes32(uint256(0xA)));
        (address accountB,) = _createK1AccountWithSalt(OWNER_PK, bytes32(uint256(0xB)));
        assertTrue(accountA != accountB);

        bytes32 appHash = keccak256("sign in to dapp");
        bytes memory sigForA =
            _wrapLocal(_buildK1Auth(OWNER_PK, keystore.replaySafeHash(accountA, block.chainid, appHash)));

        (bytes32 actorId,) = keystore.validateSignature(accountA, appHash, sigForA);
        assertEq(actorId, bytes32(uint256(uint160(vm.addr(OWNER_PK)))));

        vm.expectRevert();
        keystore.validateSignature(accountB, appHash, sigForA);
    }

    function test_replaySafeHash_isAccountScoped() public {
        (address accountA,) = _createK1AccountWithSalt(OWNER_PK, bytes32(uint256(0xA)));
        (address accountB,) = _createK1AccountWithSalt(OWNER_PK, bytes32(uint256(0xB)));
        bytes32 appHash = keccak256("msg");

        assertTrue(
            keystore.replaySafeHash(accountA, block.chainid, appHash)
                != keystore.replaySafeHash(accountB, block.chainid, appHash)
        );
    }

    function test_replaySafeHash_bindsChainId() public {
        (address account,) = _createK1AccountWithSalt(OWNER_PK, bytes32(uint256(1)));
        bytes32 appHash = keccak256("msg");

        bytes32 local = keystore.replaySafeHash(account, block.chainid, appHash);
        bytes32 multichain = keystore.replaySafeHash(account, 0, appHash);
        assertTrue(local != multichain);
        assertTrue(keystore.replaySafeHash(account, block.chainid + 1, appHash) != local);
    }

    function test_envelopeDigest_matchesReplaySafeHashPerType() public {
        (address account,) = _createK1AccountWithSalt(OWNER_PK, bytes32(uint256(1)));
        bytes32 appHash = keccak256("msg");

        assertEq(
            keystore.envelopeDigest(Keystore.SignatureType.Local, account, appHash),
            keystore.replaySafeHash(account, block.chainid, appHash)
        );
        assertEq(
            keystore.envelopeDigest(Keystore.SignatureType.Multichain, account, appHash),
            keystore.replaySafeHash(account, 0, appHash)
        );

        vm.expectRevert(abi.encodeWithSelector(Keystore.UnknownSignatureType.selector, uint8(0)));
        keystore.envelopeDigest(Keystore.SignatureType.Invalid, account, appHash);
    }

    function test_validateSignature_rejectsNonOwner() public {
        (address account,) = _createK1AccountWithSalt(OWNER_PK, bytes32(uint256(1)));
        bytes32 appHash = keccak256("hello world");
        bytes memory signable =
            _wrapLocal(_buildK1Auth(0xBEEF, keystore.replaySafeHash(account, block.chainid, appHash)));

        vm.expectRevert();
        keystore.validateSignature(account, appHash, signable);
    }
}
