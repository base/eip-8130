// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Test, console} from "forge-std/Test.sol";

import {Keystore} from "../../../src/Keystore.sol";
import {DefaultAccount} from "../../../src/accounts/DefaultAccount.sol";
import {DelegateAuthenticator} from "../../../src/authenticators/DelegateAuthenticator.sol";
import {P256Authenticator} from "../../../src/authenticators/P256Authenticator.sol";
import {ThresholdAuthenticator} from "../../../src/authenticators/ThresholdAuthenticator.sol";
import {WebAuthnAuthenticator} from "../../../src/authenticators/WebAuthnAuthenticator.sol";
import {KeystoreAccountFactory} from "../../../src/factories/KeystoreAccountFactory.sol";
import {ActorId} from "../../../src/libraries/ActorId.sol";
import {Scopes} from "../../../src/libraries/Scopes.sol";

/// @dev Measures canonical authenticator gas (cold vs warm).
contract GasBenchmarkTest is Test {
    P256Authenticator p256;
    WebAuthnAuthenticator webAuthn;
    DelegateAuthenticator delegate;
    ThresholdAuthenticator threshold;
    Keystore keystore;
    KeystoreAccountFactory factory;
    address defaultImpl;

    bytes32 testHash;
    bytes p256Data;
    bytes delegateData;
    bytes thresholdData;

    function setUp() public {
        p256 = new P256Authenticator();
        webAuthn = new WebAuthnAuthenticator();
        keystore = new Keystore();
        delegate = new DelegateAuthenticator(address(keystore));
        threshold = new ThresholdAuthenticator(address(delegate));
        factory = new KeystoreAccountFactory(address(keystore));
        defaultImpl = address(new DefaultAccount(address(keystore)));

        testHash = keccak256("benchmark");

        // P256 data
        {
            uint256 pk = 0xBEEF;
            (uint256 pubXu, uint256 pubYu) = vm.publicKeyP256(pk);
            (bytes32 r, bytes32 s) = vm.signP256(pk, testHash);
            p256Data = abi.encodePacked(r, s, bytes32(pubXu), bytes32(pubYu), uint8(0));
        }

        // Delegate data
        {
            uint256 pkA = 0xA001;
            address signerA = vm.addr(pkA);
            Keystore.InitialActor[] memory actorsA = new Keystore.InitialActor[](1);
            actorsA[0] = Keystore.InitialActor({
                actorId: ActorId.fromAddress(signerA),
                authenticator: keystore.K1_AUTHENTICATOR(),
                expiry: 0,
                scope: Scopes.OWNER
            });
            address accountA = factory.createAccount(bytes32("benchA"), defaultImpl, actorsA);
            (uint8 v, bytes32 r, bytes32 s) = vm.sign(pkA, testHash);
            bytes memory nestedAuth = abi.encodePacked(keystore.K1_AUTHENTICATOR(), r, s, v);
            delegateData = abi.encodePacked(accountA, Scopes.OPERATOR, nestedAuth);
        }

        // Threshold data (2-of-3 K1)
        {
            uint256 pk1 = 0x101;
            uint256 pk2 = 0x202;
            uint256 pk3 = 0x303;
            ThresholdAuthenticator.Owner[] memory owners = new ThresholdAuthenticator.Owner[](3);
            uint256[] memory pks = new uint256[](3);
            owners[0] = ThresholdAuthenticator.Owner({
                actorId: ActorId.fromAddress(vm.addr(pk1)), authenticator: keystore.K1_AUTHENTICATOR(), weight: 1
            });
            owners[1] = ThresholdAuthenticator.Owner({
                actorId: ActorId.fromAddress(vm.addr(pk2)), authenticator: keystore.K1_AUTHENTICATOR(), weight: 1
            });
            owners[2] = ThresholdAuthenticator.Owner({
                actorId: ActorId.fromAddress(vm.addr(pk3)), authenticator: keystore.K1_AUTHENTICATOR(), weight: 1
            });
            pks[0] = pk1;
            pks[1] = pk2;
            pks[2] = pk3;
            for (uint256 i; i < 3; i++) {
                for (uint256 j = i + 1; j < 3; j++) {
                    if (owners[j].actorId < owners[i].actorId) {
                        (owners[i], owners[j]) = (owners[j], owners[i]);
                        (pks[i], pks[j]) = (pks[j], pks[i]);
                    }
                }
            }
            ThresholdAuthenticator.Config memory cfg =
                ThresholdAuthenticator.Config({salt: bytes32(0), version: 0, threshold: 2, owners: owners});
            bytes32 digest = threshold.approvalDigest(testHash, threshold.computeConfigHash(cfg));
            ThresholdAuthenticator.Approval[] memory apps = new ThresholdAuthenticator.Approval[](2);
            (uint8 v0, bytes32 r0, bytes32 s0) = vm.sign(pks[0], digest);
            (uint8 v1, bytes32 r1, bytes32 s1) = vm.sign(pks[1], digest);
            apps[0] = ThresholdAuthenticator.Approval({ownerIndex: 0, signature: abi.encodePacked(r0, s0, v0)});
            apps[1] = ThresholdAuthenticator.Approval({ownerIndex: 1, signature: abi.encodePacked(r1, s1, v1)});
            thresholdData = abi.encode(cfg, apps);
        }
    }

    function test_gasP256Authenticator() public {
        p256.authenticate(testHash, p256Data);
        uint256 gas0 = gasleft();
        p256.authenticate(testHash, p256Data);
        emit log_named_uint("P256Authenticator.authenticate (warm)", gas0 - gasleft());
    }

    function test_gasDelegateAuthenticator() public {
        delegate.authenticate(testHash, delegateData);
        uint256 gas0 = gasleft();
        delegate.authenticate(testHash, delegateData);
        emit log_named_uint("DelegateAuthenticator.authenticate (warm)", gas0 - gasleft());
    }

    function test_gasThresholdAuthenticator() public {
        threshold.authenticate(testHash, thresholdData);
        uint256 gas0 = gasleft();
        threshold.authenticate(testHash, thresholdData);
        emit log_named_uint("ThresholdAuthenticator.authenticate 2-of-3 K1 (warm)", gas0 - gasleft());
    }

    function test_gasSummary() public {
        console.log("");
        console.log("=== EIP-8130 Authenticator Gas Benchmark ===");
        {
            uint256 g0 = gasleft();
            p256.authenticate(testHash, p256Data);
            uint256 cold = g0 - gasleft();
            g0 = gasleft();
            p256.authenticate(testHash, p256Data);
            console.log("  P256Authenticator             cold=%s warm=%s", cold, g0 - gasleft());
        }
        {
            uint256 g0 = gasleft();
            delegate.authenticate(testHash, delegateData);
            uint256 cold = g0 - gasleft();
            g0 = gasleft();
            delegate.authenticate(testHash, delegateData);
            console.log("  DelegateAuthenticator         cold=%s warm=%s", cold, g0 - gasleft());
        }
        {
            uint256 g0 = gasleft();
            threshold.authenticate(testHash, thresholdData);
            uint256 cold = g0 - gasleft();
            g0 = gasleft();
            threshold.authenticate(testHash, thresholdData);
            console.log("  ThresholdAuthenticator (2/3)  cold=%s warm=%s", cold, g0 - gasleft());
        }
    }
}
