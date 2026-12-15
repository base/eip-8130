// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

/// @dev Canonical address of the EIP-8430 / EIP-8130 Transaction Context precompile.
address constant TX_CONTEXT_ADDRESS = 0x813000000000000000000000000000000000aa02;

/// @notice Reference interface for the Transaction Context precompile at TX_CONTEXT_ADDRESS.
///         Read-only. Outside an EIP-8430 transaction, every function returns the zero value
///         (except `getTransactionPayer()`, which returns `tx.origin` per EIP-8430).
interface ITransactionContext {
    struct Call {
        address to;
        uint256 value;
        bytes data;
    }

    function getTransactionSender() external view returns (address);
    function getTransactionPayer() external view returns (address);
    function getTransactionCalls() external view returns (Call[][] memory);
    function getTransactionGasLimit() external view returns (uint256);
}
