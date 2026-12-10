// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Keystore} from "../../src/Keystore.sol";

/// @notice {Keystore} with simulated account code for designators the test EVM cannot hold (EIP-7851 `0xef0101`).
contract KeystoreHarness is Keystore {
    struct SimulatedCode {
        bool set;
        uint256 size;
        bytes3 prefix;
    }

    mapping(address account => SimulatedCode) internal _simulatedCode;

    function simulateCode(address account, uint256 size, bytes3 prefix) external {
        _simulatedCode[account] = SimulatedCode({set: true, size: size, prefix: prefix});
    }

    function _codePrefix(address account) internal view override returns (uint256 size, bytes3 prefix) {
        SimulatedCode memory s = _simulatedCode[account];
        if (s.set) return (s.size, s.prefix);
        return super._codePrefix(account);
    }
}
