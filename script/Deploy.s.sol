// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.30;

import {Script, console} from "forge-std/Script.sol";

import {Keystore} from "../src/Keystore.sol";
import {DefaultAccount} from "../src/accounts/DefaultAccount.sol";
import {DelegateAuthenticator} from "../src/authenticators/DelegateAuthenticator.sol";
import {P256Authenticator} from "../src/authenticators/P256Authenticator.sol";
import {ThresholdAuthenticator} from "../src/authenticators/ThresholdAuthenticator.sol";
import {WebAuthnAuthenticator} from "../src/authenticators/WebAuthnAuthenticator.sol";
import {KeystoreAccountFactory} from "../src/factories/KeystoreAccountFactory.sol";
import {SessionPolicy} from "../src/policies/SessionPolicy.sol";

/// @dev Deterministic CREATE2 deployment proxy — same address on every EVM chain.
address constant CREATE2_FACTORY = 0x4e59b44847b379578588920cA78FbF26c0B4956C;

bytes32 constant DEFAULT_SALT = bytes32(0);

/// @notice Deploys the EIP-8130 Keystore, canonical authenticators, and suggested reference implementations
///         (external CREATE2 account factory, reference DefaultAccount, and example SessionPolicy).
contract Deploy is Script {
    function _addr(bytes memory initCode, bytes32 salt) internal pure returns (address) {
        return address(
            uint160(uint256(keccak256(abi.encodePacked(bytes1(0xff), CREATE2_FACTORY, salt, keccak256(initCode)))))
        );
    }

    function _create2(bytes memory initCode, bytes32 salt) internal returns (address addr) {
        addr = _addr(initCode, salt);
        if (addr.code.length > 0) return addr;
        (bool ok,) = CREATE2_FACTORY.call(abi.encodePacked(salt, initCode));
        require(ok && addr.code.length > 0, "create2 deployment failed");
    }

    function addresses() public pure {
        address keystore = _addr(type(Keystore).creationCode, DEFAULT_SALT);
        address delegate =
            _addr(abi.encodePacked(type(DelegateAuthenticator).creationCode, abi.encode(keystore)), DEFAULT_SALT);
        address threshold =
            _addr(abi.encodePacked(type(ThresholdAuthenticator).creationCode, abi.encode(delegate)), DEFAULT_SALT);
        address factory =
            _addr(abi.encodePacked(type(KeystoreAccountFactory).creationCode, abi.encode(keystore)), DEFAULT_SALT);
        address defaultAccount =
            _addr(abi.encodePacked(type(DefaultAccount).creationCode, abi.encode(keystore)), DEFAULT_SALT);

        console.log("Keystore:                ", keystore);
        console.log("");
        console.log("=== Canonical Authenticators ===");
        console.log("(secp256k1 is built in: Keystore.K1_AUTHENTICATOR() == address(1))");
        console.log("P256Authenticator:       ", _addr(type(P256Authenticator).creationCode, DEFAULT_SALT));
        console.log("WebAuthnAuthenticator:   ", _addr(type(WebAuthnAuthenticator).creationCode, DEFAULT_SALT));
        console.log("DelegateAuthenticator:   ", delegate);
        console.log("ThresholdAuthenticator:  ", threshold);
        console.log("");
        console.log("=== Suggested Implementations (Optional) ===");
        console.log("KeystoreAccountFactory:  ", factory);
        console.log("DefaultAccount:          ", defaultAccount);
        console.log("SessionPolicy:           ", _addr(type(SessionPolicy).creationCode, DEFAULT_SALT));
    }

    function run() public {
        vm.startBroadcast();

        address keystore = _create2(type(Keystore).creationCode, DEFAULT_SALT);
        address p256 = _create2(type(P256Authenticator).creationCode, DEFAULT_SALT);
        address webAuthn = _create2(type(WebAuthnAuthenticator).creationCode, DEFAULT_SALT);
        address delegate =
            _create2(abi.encodePacked(type(DelegateAuthenticator).creationCode, abi.encode(keystore)), DEFAULT_SALT);
        address threshold =
            _create2(abi.encodePacked(type(ThresholdAuthenticator).creationCode, abi.encode(delegate)), DEFAULT_SALT);

        address factory =
            _create2(abi.encodePacked(type(KeystoreAccountFactory).creationCode, abi.encode(keystore)), DEFAULT_SALT);
        address defaultAccount =
            _create2(abi.encodePacked(type(DefaultAccount).creationCode, abi.encode(keystore)), DEFAULT_SALT);
        address sessionPolicy = _create2(type(SessionPolicy).creationCode, DEFAULT_SALT);

        vm.stopBroadcast();

        console.log("Keystore:                ", keystore);
        console.log("P256Authenticator:       ", p256);
        console.log("WebAuthnAuthenticator:   ", webAuthn);
        console.log("DelegateAuthenticator:   ", delegate);
        console.log("ThresholdAuthenticator:  ", threshold);
        console.log("KeystoreAccountFactory:  ", factory);
        console.log("DefaultAccount:          ", defaultAccount);
        console.log("SessionPolicy:           ", sessionPolicy);
    }
}
