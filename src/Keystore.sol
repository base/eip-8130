// SPDX-License-Identifier: MIT
pragma solidity 0.8.36;

import {IAuthenticator} from "./interfaces/IAuthenticator.sol";
import {IKeystoreImport} from "./interfaces/IKeystoreImport.sol";
import {ActorId} from "./libraries/ActorId.sol";
import {Scopes} from "./libraries/Scopes.sol";

/// @notice Keystore system contract for EIP-8130.
///         Manages actor authorization, one-time constructor initialization for external CREATE2 factories,
///         existing-contract import, sequenced account-change batches, and signature authentication.
///         On chains that enshrine EIP-8130 this address behaves as a precompile; on all other EVM chains
///         this identical contract is deployed at the same deterministic address.
///
/// @author Coinbase
contract Keystore {
    // ≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡
    // STRUCTS & ENUMS
    // ≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡

    /// @notice An actor's authorization: authenticator, expiry, and scope. Field order matches the normative
    ///         packed actor-config layout: authenticator(20) ‖ expiry(6) ‖ scope(1) ‖ reserved(5) = 32 bytes.
    struct ActorConfig {
        address authenticator;
        uint48 expiry; // Unix seconds; 0 = no expiry. MUST be 0 when (scope & Scopes.CONFIG) != 0.
        uint8 scope; // Fail-closed capability bitmask (see {Scopes}); 0x00 is invalid on write.
    }

    /// @notice Initial actor for constructor initialization and account import. Expiry is always 0.
    struct InitialActor {
        bytes32 actorId;
        address authenticator;
        uint8 scope;
    }

    /// @notice A single actor mutation within a {SignedAccountChanges} batch.
    ///
    /// @dev `authenticator == address(0)` revokes `actorId` (requires `expiry == 0 && scope == 0`).
    ///      `authenticator != address(0)` authorizes/upserts `actorId` (requires a valid scope for `authenticator`
    ///      and `!(Scopes.isConfig(scope) && expiry != 0)`).
    struct ActorUpdate {
        bytes32 actorId;
        address authenticator;
        uint48 expiry;
        uint8 scope;
    }

    /// @notice The replay domain a {SignedAccountChanges} batch is bound to.
    ///
    /// @dev {Local} binds `block.chainid`; {Multichain} binds chainId 0 (all chains).
    enum AccountChangeChannel {
        Local,
        Multichain
    }

    /// @notice An ordered, atomic batch of actor updates with its replay binding and admin signature.
    struct SignedAccountChanges {
        AccountChangeChannel channel;
        uint64 sequence;
        ActorUpdate[] updates;
        bytes signature; // CONFIG: authenticator(20) || data
    }

    /// @notice Per-account packed state: both monotonic change counters and account flags.
    ///
    /// @dev Packed into a single storage slot; layout is normative:
    ///      multichainSequence(8) ‖ localSequence(8) ‖ flags(1) ‖ reserved(15) = 32 bytes.
    ///      An account has Keystore state (is "initialized") iff any field is non-zero.
    struct AccountState {
        uint64 multichainSequence; // 8 bytes – monotonic Multichain (chainId 0) counter
        uint64 localSequence; // 8 bytes – monotonic Local (block.chainid) counter
        uint8 flags; // 1 byte  – bit 0: FLAG_DEFAULT_EOA_REVOKED; bits 1–7 reserved, MUST stay zero
        // 15 bytes reserved; MUST stay zero.
    }

    /// @notice The chain-scoping channel a signature envelope's leading type byte selects.
    ///
    /// @dev Read from the envelope's leading byte: Local = 0x01 (block.chainid), Multichain = 0x02 (chainId = 0).
    enum SignatureType {
        Invalid,
        Local,
        Multichain
    }

    // ≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡
    // CONSTANTS
    // ≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡

    /// @notice Typehash binding an {importAccount} confirmation to its accountId and returned actor set.
    /// @dev NOT EIP-712 compliant, to mitigate eth_signTypedData phishing. First byte 0xaf (RLP string prefix).
    bytes32 public constant ACTOR_INITIALIZATION_TYPEHASH = keccak256(
        "ActorInitialization(bytes32 accountId,InitialActor[] initialActors)"
        "InitialActor(bytes32 actorId,address authenticator,uint8 scope)"
    );

    /// @notice Typehash used to structurally hash each {InitialActor} within an import digest.
    bytes32 public constant INITIAL_ACTOR_TYPEHASH =
        keccak256("InitialActor(bytes32 actorId,address authenticator,uint8 scope)");

    /// @notice Typehash binding a {SignedAccountChanges} batch to its account, chainId, sequence, and updates.
    /// @dev NOT EIP-712 compliant, to mitigate eth_signTypedData phishing. First byte 0xa8 (RLP string prefix,
    ///      provably neither an EIP-2718 type byte nor an RLP list).
    bytes32 public constant SIGNED_ACCOUNT_CHANGES_TYPEHASH = keccak256(
        "AccountChangeBatch(address account,uint256 chainId,uint64 sequence,ActorUpdate[] updates)"
        "ActorUpdate(bytes32 actorId,address authenticator,uint48 expiry,uint8 scope)"
    );

    /// @notice Typehash used to structurally hash each {ActorUpdate} within a signed change batch.
    bytes32 public constant ACTOR_UPDATE_TYPEHASH =
        keccak256("ActorUpdate(bytes32 actorId,address authenticator,uint48 expiry,uint8 scope)");

    /// @notice Typehash binding a user signature to its account and chainId.
    /// @dev NOT EIP-712 compliant, to mitigate eth_signTypedData phishing. First byte 0x9b (RLP string prefix).
    bytes32 public constant SIGNED_MESSAGE_TYPEHASH =
        keccak256("SignedMessageEnvelope(address account,uint256 chainId,bytes32 hash)");

    /// @notice Native secp256k1 authenticator sentinel (internal ecrecover).
    ///         address(0) is reserved as the empty-slot sentinel and is never a valid authenticator.
    address public constant K1_AUTHENTICATOR = address(1);

    /// @notice Non-signing sentinel authenticator marking an actor as an execution-time policy record
    ///         (`0x8fFF0e9e56bC594C5452C9e355284b069a00b3Cd`, outside the EIP-1352 precompile range).
    ///         Valid to authorize in `_actors`, but always rejected in {_authenticate} so policy records can never
    ///         satisfy {authenticateActor}, {validateSignature}, transaction auth, or config changes.
    address public constant POLICY_AUTHENTICATOR = Scopes.POLICY_AUTHENTICATOR;

    /// @notice One-way AccountState.flags bit: disables the implicit EOA self-actor path and, on chains that
    ///         enshrine EIP-8130, permanently retires legacy transaction types (Types 0–4) and EIP-7702
    ///         authorization tuples signed by the account's native secp256k1 key.
    ///         Set on {initializeAccount}, {importAccount}, and any authorize/revoke touching the self-actorId.
    ///         Once set, this bit is never cleared.
    uint8 public constant FLAG_DEFAULT_EOA_REVOKED = 0x01;

    /// @dev secp256k1 half-order (n/2) for EIP-2 low-s canonical signature enforcement.
    uint256 internal constant SECP256K1_HALF_ORDER = 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0;

    // ≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡
    // EVENTS
    // ≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡

    /// @notice Emitted when an actor is authorized (created or updated).
    /// @param account The account whose actor was authorized.
    /// @param actorId The authorized actor's identifier.
    /// @param actorData Tightly packed 32-byte config: authenticator(20) ‖ expiry(6) ‖ scope(1) ‖ reserved(5).
    event ActorAuthorized(address indexed account, bytes32 indexed actorId, bytes actorData);

    /// @notice Emitted when an actor is revoked from an account.
    /// @param account The account whose actor was revoked.
    /// @param actorId The revoked actor's identifier.
    event ActorRevoked(address indexed account, bytes32 indexed actorId);

    /// @notice Emitted when a newly constructed account initializes its actors via {initializeAccount}.
    /// @param account The initialized account address.
    event AccountInitialized(address indexed account);

    /// @notice Emitted when an existing deployed contract imports its actors via {importAccount}.
    /// @param account The imported account address.
    event AccountImported(address indexed account);

    /// @notice Protocol-injected receipt log for successful EIP-8430 delegation updates (not emitted in EVM).
    /// @param account The account whose delegation was updated.
    /// @param target The delegation target.
    event DelegationApplied(address indexed account, address target);

    // ≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡
    // ERRORS
    // ≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡

    /// @notice An account address argument was the zero address.
    error ZeroAccount();

    /// @notice {initializeAccount} was called by an address that already has runtime code.
    error AlreadyDeployed();

    /// @notice {initializeAccount} was called directly by an EOA (`msg.sender == tx.origin`).
    error OnlyConstructor();

    /// @notice The account already has Keystore state and cannot be initialized or imported again.
    error AlreadyInitialized();

    /// @notice The batch signer does not carry {Scopes.CONFIG}.
    error UnauthorizedAccountChange();

    /// @notice {IKeystoreImport.confirmKeystoreImport} reverted or returned a mismatched digest.
    error ImportNotConfirmed();

    /// @notice A batch's sequence did not match the account's current counter on the selected channel.
    error BadSequence(uint64 expected, uint64 provided);

    /// @notice The selected channel's uint64 sequence counter is saturated and cannot advance.
    error SequenceSaturated();

    /// @notice A signed batch carried no updates.
    error EmptyChangeSet();

    /// @notice An update targeted the zero actorId.
    error InvalidActorId();

    /// @notice An authorization carried a zero scope, or a policy scope / {POLICY_AUTHENTICATOR} mismatch
    ///         (a policy record MUST be exactly {Scopes.POLICY} under {POLICY_AUTHENTICATOR}, and vice versa).
    error InvalidScope();

    /// @notice An authorization set a non-zero expiry on a {Scopes.CONFIG} actor.
    error ConfigCannotExpire();

    /// @notice A revocation (`authenticator == address(0)`) carried non-zero `expiry` or `scope`.
    error InvalidRevoke();

    /// @notice The auth blob is shorter than the 20-byte authenticator prefix.
    error InvalidAuthLength();

    /// @notice A bootstrap actor set was empty.
    error NoInitialActors();

    /// @notice Bootstrap actors were not strictly ascending by `actorId` (unsorted, duplicate, or zero).
    error ActorsNotSortedOrDuplicate();

    /// @notice An authenticator was `address(0)`.
    error InvalidAuthenticator();

    /// @notice An authenticator returned `bytes32(0)` (authentication failed).
    error AuthenticationFailed();

    /// @notice The resolved actor is not registered under the presented authenticator.
    error AuthenticatorMismatch();

    /// @notice The actor's expiry has passed (`block.timestamp > expiry`).
    error ActorExpired();

    /// @notice A secp256k1 signature was malformed, non-canonical (v / high-s), or failed ecrecover.
    error InvalidSignature();

    /// @notice The account's implicit EOA key has been revoked and no explicit K1 self-actor is registered.
    error DefaultEoaRevoked();

    /// @notice The signature envelope's leading byte is not a recognized {SignatureType}.
    error UnknownSignatureType(uint8 sigType);

    /// @notice The signature envelope was empty (missing its leading type byte).
    error EmptySignatureEnvelope();

    // ≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡
    // STORAGE
    // ≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡

    /// @notice Per-actor config: single 32-byte slot (`authenticator ‖ expiry ‖ scope ‖ reserved`).
    /// @dev `account` is inner-most to satisfy ERC-7562 storage-access rules for ERC-4337 compatibility.
    mapping(bytes32 actorId => mapping(address account => ActorConfig)) internal _actors;

    /// @notice Per-account packed state: both monotonic change counters and account flags (single slot).
    mapping(address account => AccountState) internal _accountState;

    // ≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡
    // MODIFIERS
    // ≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡

    modifier nonZeroAccount(address account) {
        if (account == address(0)) revert ZeroAccount();
        _;
    }

    // ≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡
    // ACCOUNT BOOTSTRAP
    // ≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡

    /// @notice One-time constructor initialization for newly deployed accounts created by external CREATE2 factories.
    ///
    /// @dev Strictly constructor-only:
    ///      - `msg.sender.code.length == 0` blocks every already-deployed contract and EIP-7702 delegated EOA.
    ///      - `msg.sender != tx.origin` blocks bare EOAs (preventing phishing and operator escalation).
    ///      - `!_isInitialized(msg.sender)` enforces one-time initialization.
    ///      External factories MUST commit `initialActors` into their CREATE2 `initCode` (or salt) so the account
    ///      address cryptographically binds its bootstrap authority across every chain.
    ///      Sets {FLAG_DEFAULT_EOA_REVOKED}; all initial actors have `expiry == 0`.
    ///
    /// @param initialActors Bootstrap actors, strictly ascending by `actorId`, each with a non-zero authenticator and
    ///        a valid scope for it.
    function initializeAccount(InitialActor[] calldata initialActors) external nonZeroAccount(msg.sender) {
        address account = msg.sender;
        if (account.code.length != 0) revert AlreadyDeployed();
        if (account == tx.origin) revert OnlyConstructor();
        if (_isInitialized(account)) revert AlreadyInitialized();

        _validateInitialActors(initialActors);

        _accountState[account].flags = FLAG_DEFAULT_EOA_REVOKED;
        _initializeActors(account, initialActors);
        emit AccountInitialized(account);
    }

    /// @notice One-time opt-in import for an already-deployed smart account (`msg.sender`).
    ///
    /// @dev Calls {IKeystoreImport.confirmKeystoreImport} via `STATICCALL` on `msg.sender`, validates the returned
    ///      actor set (failing with its specific validation error before digest mismatch), and installs it only
    ///      when `digest == computeImportDigest(msg.sender, actors)`.
    ///      Sets {FLAG_DEFAULT_EOA_REVOKED}; all imported actors have `expiry == 0`.
    function importAccount() external nonZeroAccount(msg.sender) {
        address account = msg.sender;
        if (_isInitialized(account)) revert AlreadyInitialized();

        (bool success, bytes memory result) =
            account.staticcall(abi.encodeCall(IKeystoreImport.confirmKeystoreImport, ()));
        if (!success) revert ImportNotConfirmed();

        (bytes32 digest, InitialActor[] memory actors) = abi.decode(result, (bytes32, InitialActor[]));
        _validateInitialActors(actors);

        if (digest != computeImportDigest(account, actors)) revert ImportNotConfirmed();

        _accountState[account].flags = FLAG_DEFAULT_EOA_REVOKED;
        _initializeActors(account, actors);
        emit AccountImported(account);
    }

    /// @notice Computes the typed digest {IKeystoreImport.confirmKeystoreImport} must return for `(account, initialActors)`.
    function computeImportDigest(address account, InitialActor[] memory initialActors) public pure returns (bytes32) {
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
            abi.encode(ACTOR_INITIALIZATION_TYPEHASH, _selfActorId(account), keccak256(abi.encodePacked(actorHashes)))
        );
    }

    // ≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡
    // ACCOUNT CHANGES
    // ≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡

    /// @notice Applies an ordered, atomic batch of actor updates authenticated by a {Scopes.CONFIG} signature.
    ///
    /// @dev Each batch rides either the {Local} (`block.chainid`) or {Multichain} (`chainId == 0`) sequenced channel.
    ///      The selected counter advances before applying updates (which also marks the account initialized);
    ///      failed auth rolls everything back. Anyone may relay.
    ///
    ///      An already-expired authorization (`expiry != 0 && block.timestamp > expiry`) never reverts a sequenced
    ///      batch, so cross-chain catch-up never stalls: instead it clears any existing live actor at that `actorId`
    ///      without writing dead storage.
    ///
    /// @param account The account whose actor configuration is updated.
    /// @param batch The signed batch (channel, sequence, flat ActorUpdate[], admin signature).
    function applySignedAccountChanges(address account, SignedAccountChanges calldata batch)
        external
        nonZeroAccount(account)
    {
        if (batch.updates.length == 0) revert EmptyChangeSet();

        AccountState storage st = _accountState[account];
        bool isLocal = batch.channel == AccountChangeChannel.Local;
        uint64 current = isLocal ? st.localSequence : st.multichainSequence;

        if (batch.sequence != current) revert BadSequence(current, batch.sequence);
        if (current == type(uint64).max) revert SequenceSaturated();

        if (isLocal) {
            st.localSequence = current + 1;
        } else {
            st.multichainSequence = current + 1;
        }

        bytes32 digest = changesDigest(account, batch.channel, batch.sequence, batch.updates);
        (, uint8 scope, uint48 expiry) = authenticateActor(account, digest, batch.signature);
        if (!Scopes.isConfig(scope)) revert UnauthorizedAccountChange();
        if (_isExpired(expiry)) revert ActorExpired();

        uint256 n = batch.updates.length;
        for (uint256 i; i < n; i++) {
            _applyUpdate(account, batch.updates[i]);
        }
    }

    /// @notice Computes the typed digest signed for an {applySignedAccountChanges} batch.
    function changesDigest(
        address account,
        AccountChangeChannel channel,
        uint64 sequence,
        ActorUpdate[] calldata updates
    ) public view returns (bytes32) {
        uint256 chainId = channel == AccountChangeChannel.Multichain ? 0 : block.chainid;
        return changesDigestForChain(account, chainId, sequence, updates);
    }

    /// @notice Pure form of {changesDigest} taking an explicit `chainId` (`0` for Multichain).
    function changesDigestForChain(address account, uint256 chainId, uint64 sequence, ActorUpdate[] calldata updates)
        public
        pure
        returns (bytes32)
    {
        bytes32[] memory updateHashes = new bytes32[](updates.length);
        for (uint256 i; i < updates.length; i++) {
            ActorUpdate calldata u = updates[i];
            updateHashes[i] =
                keccak256(abi.encode(ACTOR_UPDATE_TYPEHASH, u.actorId, u.authenticator, u.expiry, u.scope));
        }
        return keccak256(
            abi.encode(
                SIGNED_ACCOUNT_CHANGES_TYPEHASH, account, chainId, sequence, keccak256(abi.encodePacked(updateHashes))
            )
        );
    }

    // ≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡
    // SIGNATURE VERIFICATION
    // ≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡

    /// @notice Envelope digest to sign for `hash` to be accepted for `account` on `chainId` (`0` = all chains).
    function replaySafeHash(address account, uint256 chainId, bytes32 hash) public pure returns (bytes32) {
        return keccak256(abi.encode(SIGNED_MESSAGE_TYPEHASH, account, chainId, hash));
    }

    /// @notice Resolves `sigType` to its bound chainId and returns the {replaySafeHash} digest.
    function envelopeDigest(SignatureType sigType, address account, bytes32 hash) public view returns (bytes32) {
        if (sigType == SignatureType.Local) return replaySafeHash(account, block.chainid, hash);
        if (sigType == SignatureType.Multichain) return replaySafeHash(account, 0, hash);
        revert UnknownSignatureType(uint8(sigType));
    }

    /// @notice Validates a typed-envelope signature (`sigType(1) ‖ authenticator(20) ‖ data`) over an app `hash`,
    ///         enforcing actor expiry and returning the verified `(actorId, scope)`.
    function validateSignature(address account, bytes32 hash, bytes calldata auth)
        external
        view
        returns (bytes32 actorId, uint8 scope)
    {
        if (auth.length == 0) revert EmptySignatureEnvelope();

        uint8 sigTypeByte = uint8(auth[0]);
        if (sigTypeByte > uint8(type(SignatureType).max)) revert UnknownSignatureType(sigTypeByte);

        bytes32 digest = envelopeDigest(SignatureType(sigTypeByte), account, hash);
        uint48 expiry;
        (actorId, scope, expiry) = authenticateActor(account, digest, auth[1:]);
        if (_isExpired(expiry)) revert ActorExpired();
    }

    /// @notice Authenticates a raw digest using `auth = authenticator(20) ‖ data`, returning `(actorId, scope, expiry)`.
    ///
    /// @dev Deliberately does NOT read `block.timestamp` so consumers with restricted validation environments
    ///      (such as EIP-8141 `VERIFY` frames) can enforce `expiry` via their own expiry mechanism (e.g.
    ///      `EXPIRY_VERIFIER`). Callers MUST enforce `expiry == 0 || block.timestamp <= expiry`.
    function authenticateActor(address account, bytes32 hash, bytes calldata auth)
        public
        view
        returns (bytes32 actorId, uint8 scope, uint48 expiry)
    {
        if (auth.length < 20) revert InvalidAuthLength();
        return _authenticate(account, hash, address(bytes20(auth[:20])), auth[20:]);
    }

    // ≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡
    // STORAGE VIEWS
    // ≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡

    /// @notice Returns the live {ActorConfig} for `(account, actorId)`, or all-zero if unknown, revoked, or expired.
    function getActorConfig(address account, bytes32 actorId) external view returns (ActorConfig memory) {
        if (actorId == _selfActorId(account) && (_accountState[account].flags & FLAG_DEFAULT_EOA_REVOKED == 0)) {
            return ActorConfig({authenticator: K1_AUTHENTICATOR, expiry: 0, scope: Scopes.OWNER});
        }
        ActorConfig memory config = _actors[actorId][account];
        if (config.authenticator != address(0) && _isExpired(config.expiry)) {
            return ActorConfig({authenticator: address(0), expiry: 0, scope: 0});
        }
        return config;
    }

    /// @notice Returns the account's change sequences and flags.
    function getAccountState(address account) external view returns (AccountState memory) {
        return _accountState[account];
    }

    // ≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡
    // INTERNAL FUNCTIONS
    // ≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡≡

    /// @dev Every Keystore write either sets {FLAG_DEFAULT_EOA_REVOKED} ({initializeAccount}, {importAccount}, any
    ///      self-actor write) or advances a sequence ({applySignedAccountChanges}); neither is ever undone.
    function _isInitialized(address account) private view returns (bool) {
        AccountState memory st = _accountState[account];
        return st.flags != 0 || st.localSequence != 0 || st.multichainSequence != 0;
    }

    function _initializeActors(address account, InitialActor[] memory initialActors) private {
        for (uint256 i; i < initialActors.length; i++) {
            _authorizeActor(
                account,
                initialActors[i].actorId,
                ActorConfig({authenticator: initialActors[i].authenticator, expiry: 0, scope: initialActors[i].scope})
            );
        }
    }

    function _applyUpdate(address account, ActorUpdate calldata u) private {
        if (u.actorId == bytes32(0)) revert InvalidActorId();

        if (u.authenticator == address(0)) {
            if (u.expiry != 0 || u.scope != 0) revert InvalidRevoke();
            _revokeActor(account, u.actorId);
            return;
        }

        if (!Scopes.isValidFor(u.authenticator, u.scope)) revert InvalidScope();
        if (Scopes.isConfig(u.scope) && u.expiry != 0) revert ConfigCannotExpire();

        // Already-expired sequenced grant: clear any existing actor at actorId without writing dead storage.
        if (_isExpired(u.expiry)) {
            _revokeActor(account, u.actorId);
            return;
        }

        _authorizeActor(
            account, u.actorId, ActorConfig({authenticator: u.authenticator, expiry: u.expiry, scope: u.scope})
        );
    }

    function _authorizeActor(address account, bytes32 actorId, ActorConfig memory config) private {
        // Any explicit write to self permanently moves self off the implicit EOA path onto _actors.
        if (actorId == _selfActorId(account)) {
            _accountState[account].flags |= FLAG_DEFAULT_EOA_REVOKED;
        }
        _actors[actorId][account] = config;
        emit ActorAuthorized(
            account, actorId, abi.encodePacked(config.authenticator, config.expiry, config.scope, bytes5(0))
        );
    }

    function _revokeActor(address account, bytes32 actorId) private {
        if (!_isAuthorized(account, actorId)) return;
        delete _actors[actorId][account];
        if (actorId == _selfActorId(account)) {
            _accountState[account].flags |= FLAG_DEFAULT_EOA_REVOKED;
        }
        emit ActorRevoked(account, actorId);
    }

    function _isAuthorized(address account, bytes32 actorId) private view returns (bool) {
        if (_actors[actorId][account].authenticator != address(0)) return true;
        if (actorId == _selfActorId(account)) {
            return (_accountState[account].flags & FLAG_DEFAULT_EOA_REVOKED) == 0;
        }
        return false;
    }

    function _validateInitialActors(InitialActor[] memory initialActors) private pure {
        if (initialActors.length == 0) revert NoInitialActors();

        bytes32 previousActorId;
        for (uint256 i; i < initialActors.length; i++) {
            InitialActor memory actor = initialActors[i];
            if (actor.actorId <= previousActorId) revert ActorsNotSortedOrDuplicate();
            if (actor.authenticator == address(0)) revert InvalidAuthenticator();
            if (!Scopes.isValidFor(actor.authenticator, actor.scope)) revert InvalidScope();
            previousActorId = actor.actorId;
        }
    }

    function _authenticate(address account, bytes32 hash, address authenticator, bytes calldata data)
        private
        view
        returns (bytes32 actorId, uint8 scope, uint48 expiry)
    {
        if (authenticator == address(0)) revert InvalidAuthenticator();
        if (authenticator == POLICY_AUTHENTICATOR) revert AuthenticationFailed();
        if (authenticator == K1_AUTHENTICATOR) {
            return _authenticateK1(account, hash, data);
        }

        actorId = IAuthenticator(authenticator).authenticate(hash, data);
        if (actorId == bytes32(0)) revert AuthenticationFailed();

        ActorConfig memory config = _actors[actorId][account];
        if (config.authenticator != authenticator) revert AuthenticatorMismatch();
        return (actorId, config.scope, config.expiry);
    }

    function _authenticateK1(address account, bytes32 hash, bytes calldata data)
        private
        view
        returns (bytes32 actorId, uint8 scope, uint48 expiry)
    {
        address recovered = _recoverSigner(hash, data);
        if (recovered == address(0)) revert InvalidSignature();

        if (recovered == account && (_accountState[account].flags & FLAG_DEFAULT_EOA_REVOKED == 0)) {
            return (_selfActorId(account), Scopes.OWNER, 0);
        }

        actorId = ActorId.fromAddress(recovered);
        ActorConfig memory config = _actors[actorId][account];
        if (config.authenticator != K1_AUTHENTICATOR) {
            if (recovered == account) revert DefaultEoaRevoked();
            revert AuthenticatorMismatch();
        }
        return (actorId, config.scope, config.expiry);
    }

    function _selfActorId(address account) private pure returns (bytes32) {
        return ActorId.fromAddress(account);
    }

    function _isExpired(uint48 expiry) private view returns (bool) {
        return expiry != 0 && block.timestamp > expiry;
    }

    function _recoverSigner(bytes32 hash, bytes calldata data) private pure returns (address) {
        if (data.length != 65) revert InvalidSignature();
        bytes32 r = bytes32(data[:32]);
        bytes32 s = bytes32(data[32:64]);
        uint8 v = uint8(data[64]);
        if (uint256(s) > SECP256K1_HALF_ORDER) revert InvalidSignature();
        if (v != 27 && v != 28) revert InvalidSignature();
        return ecrecover(hash, v, r, s);
    }
}
