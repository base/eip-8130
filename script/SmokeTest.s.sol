// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.30;

import {Script, console} from "forge-std/Script.sol";

import {Keystore} from "../src/Keystore.sol";
import {KeystoreAccountFactory} from "../src/factories/KeystoreAccountFactory.sol";
import {Scopes} from "../src/libraries/Scopes.sol";

/// @notice End-to-end smoke test against a live deployment.
contract SmokeTest is Script {
    uint256 constant SIGNER_PK = 0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80;

    function run(address keystoreAddr, address factoryAddr, address defaultImpl) public {
        address signer = vm.addr(SIGNER_PK);
        bytes32 actorId = bytes32(uint256(uint160(signer)));
        Keystore keystore = Keystore(keystoreAddr);
        KeystoreAccountFactory factory = KeystoreAccountFactory(factoryAddr);
        address k1Auth = keystore.K1_AUTHENTICATOR();

        // 1. Create account via external factory
        Keystore.InitialActor[] memory actors = new Keystore.InitialActor[](1);
        actors[0] = Keystore.InitialActor({actorId: actorId, authenticator: k1Auth, scope: Scopes.OWNER});

        vm.startBroadcast(SIGNER_PK);
        address account = factory.createAccount(bytes32(0), defaultImpl, actors);
        vm.stopBroadcast();
        console.log("[PASS] Account created via external factory:", account);

        // 2. Verify initialized actor
        Keystore.ActorConfig memory cfg = keystore.getActorConfig(account, actorId);
        require(cfg.authenticator == k1Auth && cfg.scope == Scopes.OWNER, "wrong actor config");
        console.log("[PASS] Actor initialized with OWNER scope");

        // 3. Verify K1 authentication
        bytes32 testHash = keccak256("hello EIP-8130");
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(SIGNER_PK, testHash);
        bytes memory auth = abi.encodePacked(k1Auth, r, s, v);
        (bytes32 resolvedId, uint8 scope, uint48 expiry) = keystore.authenticateActor(account, testHash, auth);
        require(resolvedId == actorId && scope == Scopes.OWNER && expiry == 0, "auth mismatch");
        console.log("[PASS] K1 authenticateActor");

        // 4. Verify 45-byte ERC-1167 proxy
        require(account.code.length == 45, "expected 45-byte ERC-1167 proxy");
        console.log("[PASS] Account is 45-byte ERC-1167 proxy");
        console.log("=== ALL SMOKE TESTS PASSED ===");
    }
}
