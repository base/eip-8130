// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {IERC20} from "openzeppelin/token/ERC20/IERC20.sol";

import {Call} from "../accounts/DefaultAccount.sol";
import {Policy} from "./Policy.sol";
import {RecurringAllowance} from "./RecurringAllowance.sol";

/// @title SessionPolicy
///
/// @notice Example unaudited session-key policy combining a call-target allowlist, per-target function-selector
///         allowlists, per-asset recipient allowlists, and per-token / native-ETH recurring or one-time spend limits.
///
/// @dev Designed to be called through a stateless account's policy executor (e.g. {DefaultAccount.executeByPolicy}).
///      Authorization, protocol-prunable expiry, surgical `delete` revocation, and slot-overwriting renewal live in
///      {Keystore} (`POLICY_AUTHENTICATOR` + `Scopes.POLICY` via `0x03`); this contract stores only mutable spend
///      usage keyed by `(account, grantId, token)`.
///      Open grants (`caller == address(0)`) are refused: this policy requires a caller-bound grant.
contract SessionPolicy is Policy {
    using RecurringAllowance for RecurringAllowance.State;

    /// @notice Per-token (or native-ETH) spend cap and allowed destinations.
    struct TokenLimit {
        address token; // ERC-20 address, or address(0) for native ETH
        uint256 limit; // Max spend per period (must fit uint160; 0 rejected)
        uint40 period; // Recurring period in seconds (0 = one-time)
        address[] recipients; // Allowed destinations (empty = any)
    }

    /// @notice A target contract and its allowed selectors.
    struct CallScope {
        address target;
        bytes4[] selectors; // Empty = any selector allowed
    }

    /// @notice Full committed configuration for a session grant.
    struct Config {
        uint256 chainId; // 0 = any chain
        TokenLimit[] tokenLimits;
        CallScope[] callScopes;
        bytes32 salt;
    }

    /// @notice Per-use action checked and returned by {onExecute}.
    struct Action {
        address target;
        uint256 value;
        bytes data;
    }

    RecurringAllowance.State internal _usage;

    bytes4 internal constant TRANSFER = IERC20.transfer.selector;
    bytes4 internal constant TRANSFER_FROM = IERC20.transferFrom.selector;
    bytes4 internal constant APPROVE = IERC20.approve.selector;

    uint40 internal constant ONE_TIME_PERIOD = type(uint40).max;

    error TargetNotAllowed(address target);
    error SelectorNotAllowed(address target, bytes4 selector);
    error RecipientNotAllowed(address target, bytes4 selector, address recipient);
    error MissingSelector();
    error LimitTooLarge(address token, uint256 limit);
    error ZeroLimit(address token);
    error NativeValueNotAllowed(uint256 value);
    error MalformedTokenCall(bytes4 selector);
    error SelfTargetNotAllowed();
    error TransferFromNotSelf(address from);
    error DuplicateTokenLimit(address token);
    error DuplicateCallScope(address target);
    error DuplicateSelector(address target, bytes4 selector);
    error OpenGrantNotSupported();
    error WrongChain(uint256 chainId);

    function isTargetAllowed(Config calldata config, address target)
        external
        pure
        returns (bool allowed, bool anySelector)
    {
        for (uint256 i; i < config.callScopes.length; i++) {
            if (config.callScopes[i].target == target) {
                return (true, config.callScopes[i].selectors.length == 0);
            }
        }
        if (target != address(0)) {
            for (uint256 i; i < config.tokenLimits.length; i++) {
                if (config.tokenLimits[i].token == target) return (true, false);
            }
        }
        return (false, false);
    }

    function getSelectorRule(Config calldata config, address target, bytes4 selector)
        external
        pure
        returns (bool allowed, bool recipientBound)
    {
        bool hasScope;
        bool anySelector;
        bool selectorListed;
        for (uint256 i; i < config.callScopes.length; i++) {
            CallScope calldata scope = config.callScopes[i];
            if (scope.target != target) continue;
            hasScope = true;
            anySelector = scope.selectors.length == 0;
            for (uint256 j; j < scope.selectors.length; j++) {
                if (scope.selectors[j] == selector) {
                    selectorListed = true;
                    break;
                }
            }
            break;
        }

        bool hasLimit;
        bool hasRecipients;
        if (target != address(0)) {
            for (uint256 i; i < config.tokenLimits.length; i++) {
                if (config.tokenLimits[i].token == target) {
                    hasLimit = true;
                    hasRecipients = config.tokenLimits[i].recipients.length > 0;
                    break;
                }
            }
        }

        if (hasScope) {
            allowed = anySelector || selectorListed;
        } else {
            allowed = hasLimit && _isErc20Selector(selector);
        }
        recipientBound = allowed && hasLimit && hasRecipients && _isErc20Selector(selector);
    }

    function isRecipientAllowed(Config calldata config, address target, bytes4 selector, address recipient)
        external
        pure
        returns (bool)
    {
        if (!_isErc20Selector(selector)) return true;
        for (uint256 i; i < config.tokenLimits.length; i++) {
            TokenLimit calldata tl = config.tokenLimits[i];
            if (tl.token != target) continue;
            if (tl.recipients.length == 0) return true;
            for (uint256 k; k < tl.recipients.length; k++) {
                if (tl.recipients[k] == recipient) return true;
            }
            return false;
        }
        return true;
    }

    function getTokenLimit(Config calldata config, address token)
        external
        pure
        returns (bool set, uint160 allowance, uint40 period)
    {
        for (uint256 i; i < config.tokenLimits.length; i++) {
            TokenLimit calldata tl = config.tokenLimits[i];
            if (tl.token == token) {
                return (true, uint160(tl.limit), tl.period == 0 ? ONE_TIME_PERIOD : tl.period);
            }
        }
        return (false, 0, 0);
    }

    function getTokenRecipients(Config calldata config, address token)
        external
        pure
        returns (address[] memory recipients)
    {
        for (uint256 i; i < config.tokenLimits.length; i++) {
            if (config.tokenLimits[i].token == token) return config.tokenLimits[i].recipients;
        }
        return new address[](0);
    }

    function getCurrentSpend(address account, bytes32 grantId, TokenLimit calldata limit)
        external
        view
        returns (RecurringAllowance.PeriodUsage memory)
    {
        if (limit.limit == 0) {
            return RecurringAllowance.PeriodUsage({start: 0, end: 0, spend: 0});
        }
        if (limit.limit > type(uint160).max) revert LimitTooLarge(limit.token, limit.limit);
        uint40 period = limit.period == 0 ? ONE_TIME_PERIOD : limit.period;
        return _usage.getCurrentPeriod(
            _spendKey(account, grantId, limit.token),
            RecurringAllowance.Limit({allowance: uint160(limit.limit), period: period, start: 0, end: type(uint40).max})
        );
    }

    function _onExecute(
        address account,
        bytes32 grantId,
        address caller,
        bytes calldata policyData,
        bytes calldata callData
    ) internal override returns (Call[] memory calls, bytes memory postData) {
        if (caller == address(0)) revert OpenGrantNotSupported();
        Config memory config = abi.decode(policyData, (Config));
        _validateConfig(account, config);
        Action[] memory actions = abi.decode(callData, (Action[]));

        calls = new Call[](actions.length);
        for (uint256 i; i < actions.length; i++) {
            _checkAction(account, grantId, config, actions[i]);
            calls[i] = Call({target: actions[i].target, value: actions[i].value, data: actions[i].data});
        }
        return (calls, "");
    }

    function _checkAction(address account, bytes32 grantId, Config memory config, Action memory action) internal {
        (bool hasScope, bool anySelector, CallScope memory scope) = _findScope(config, action.target);
        (bool hasLimit, TokenLimit memory limit) = _findTokenLimit(config, action.target);
        bool hasErc20Limit = action.target != address(0) && hasLimit;
        if (!hasScope && !hasErc20Limit) revert TargetNotAllowed(action.target);

        if (action.data.length >= 4) {
            bytes4 selector = _selectorOf(action.data);
            bool selectorAllowed = hasScope ? (anySelector || _selectorIn(scope, selector)) : _isErc20Selector(selector);
            if (!selectorAllowed) revert SelectorNotAllowed(action.target, selector);

            if (selector == TRANSFER_FROM) {
                address from = _decodeTransferFromSender(action.data);
                if (from != account) revert TransferFromNotSelf(from);
            }

            if (hasErc20Limit && _isErc20Selector(selector)) {
                (address recipient, uint256 amount) = _decodeErc20(selector, action.data);
                if (limit.recipients.length > 0 && !_recipientIn(limit.recipients, recipient)) {
                    revert RecipientNotAllowed(action.target, selector, recipient);
                }
                _consume(account, grantId, action.target, uint160(limit.limit), _period(limit), amount);
            }
        } else if (action.data.length != 0) {
            revert MissingSelector();
        } else if (!hasScope) {
            revert TargetNotAllowed(action.target);
        }

        if (action.value > 0) {
            (bool nativeSet, TokenLimit memory nativeLimit) = _findTokenLimit(config, address(0));
            if (!nativeSet) revert NativeValueNotAllowed(action.value);
            if (nativeLimit.recipients.length > 0 && !_recipientIn(nativeLimit.recipients, action.target)) {
                revert RecipientNotAllowed(action.target, bytes4(0), action.target);
            }
            _consume(account, grantId, address(0), uint160(nativeLimit.limit), _period(nativeLimit), action.value);
        }
    }

    function _validateConfig(address account, Config memory config) internal view {
        if (config.chainId != 0 && config.chainId != block.chainid) revert WrongChain(config.chainId);
        for (uint256 i; i < config.tokenLimits.length; i++) {
            TokenLimit memory tl = config.tokenLimits[i];
            if (tl.limit == 0) revert ZeroLimit(tl.token);
            if (tl.limit > type(uint160).max) revert LimitTooLarge(tl.token, tl.limit);
            for (uint256 d; d < i; d++) {
                if (config.tokenLimits[d].token == tl.token) revert DuplicateTokenLimit(tl.token);
            }
        }

        for (uint256 i; i < config.callScopes.length; i++) {
            CallScope memory scope = config.callScopes[i];
            for (uint256 d; d < i; d++) {
                if (config.callScopes[d].target == scope.target) revert DuplicateCallScope(scope.target);
            }
            if (scope.target == account) revert SelfTargetNotAllowed();

            for (uint256 j; j < scope.selectors.length; j++) {
                for (uint256 d; d < j; d++) {
                    if (scope.selectors[d] == scope.selectors[j]) {
                        revert DuplicateSelector(scope.target, scope.selectors[j]);
                    }
                }
            }
        }
    }

    function _consume(address account, bytes32 grantId, address token, uint160 allowance, uint40 period, uint256 amount)
        internal
    {
        if (amount == 0) return;
        _usage.useLimit(
            _spendKey(account, grantId, token),
            RecurringAllowance.Limit({allowance: allowance, period: period, start: 0, end: type(uint40).max}),
            amount
        );
    }

    function _spendKey(address account, bytes32 grantId, address token) internal pure returns (bytes32) {
        return keccak256(abi.encode(account, grantId, token));
    }

    function _period(TokenLimit memory limit) internal pure returns (uint40) {
        return limit.period == 0 ? ONE_TIME_PERIOD : limit.period;
    }

    function _findTokenLimit(Config memory config, address token)
        internal
        pure
        returns (bool set, TokenLimit memory limit)
    {
        for (uint256 i; i < config.tokenLimits.length; i++) {
            if (config.tokenLimits[i].token == token) {
                limit = config.tokenLimits[i];
                if (limit.limit > type(uint160).max) revert LimitTooLarge(limit.token, limit.limit);
                return (true, limit);
            }
        }
        return (false, limit);
    }

    function _findScope(Config memory config, address target)
        internal
        pure
        returns (bool allowed, bool anySelector, CallScope memory scope)
    {
        for (uint256 i; i < config.callScopes.length; i++) {
            if (config.callScopes[i].target == target) {
                scope = config.callScopes[i];
                return (true, scope.selectors.length == 0, scope);
            }
        }
        return (false, false, scope);
    }

    function _selectorIn(CallScope memory scope, bytes4 selector) internal pure returns (bool) {
        for (uint256 j; j < scope.selectors.length; j++) {
            if (scope.selectors[j] == selector) return true;
        }
        return false;
    }

    function _recipientIn(address[] memory recipients, address recipient) internal pure returns (bool) {
        for (uint256 i; i < recipients.length; i++) {
            if (recipients[i] == recipient) return true;
        }
        return false;
    }

    function _isErc20Selector(bytes4 selector) internal pure returns (bool) {
        return selector == TRANSFER || selector == TRANSFER_FROM || selector == APPROVE;
    }

    function _selectorOf(bytes memory data) internal pure returns (bytes4 selector) {
        assembly ("memory-safe") {
            selector := and(mload(add(data, 0x20)), shl(224, 0xffffffff))
        }
    }

    function _decodeErc20(bytes4 selector, bytes memory data)
        internal
        pure
        returns (address recipient, uint256 amount)
    {
        uint256 recipientWord;
        if (selector == TRANSFER || selector == APPROVE) {
            if (data.length < 4 + 64) revert MalformedTokenCall(selector);
            assembly ("memory-safe") {
                recipientWord := mload(add(data, 0x24))
                amount := mload(add(data, 0x44))
            }
        } else {
            if (data.length < 4 + 96) revert MalformedTokenCall(selector);
            assembly ("memory-safe") {
                recipientWord := mload(add(data, 0x44))
                amount := mload(add(data, 0x64))
            }
        }
        recipient = address(uint160(recipientWord));
    }

    function _decodeTransferFromSender(bytes memory data) internal pure returns (address from) {
        if (data.length < 4 + 96) revert MalformedTokenCall(TRANSFER_FROM);
        uint256 fromWord;
        assembly ("memory-safe") {
            fromWord := mload(add(data, 0x24))
        }
        from = address(uint160(fromWord));
    }
}
