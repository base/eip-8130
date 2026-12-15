# EIP-8130

Reference implementation for [EIP-8130: Keystore Accounts](https://github.com/ethereum/EIPs/blob/master/EIPS/eip-8130.md).

> **Warning** — This is an active work in progress. The spec is changing and the code has not been audited. Do not use in production.

## Overview

EIP-8130 defines the **Keystore**, an onchain account configuration contract (enshrinable as a precompile at `KEYSTORE_ADDRESS`) that binds each account's actors to `IAuthenticator` contracts with a fail-closed `uint8` scope and optional expiry.

## Contracts

### Core Protocol Contracts

| Contract | Role | Description |
|----------|------|-------------|
| `Keystore` | System / Precompile | Minimal store of each account's own actors (`initializeAccount`, `importAccount`, `applySignedAccountChanges`, `authenticateActor`, `validateSignature`, `getActorConfig`, `getAccountState`). 1 slot per actor, optional expiry, no built-in factory, no lock, no epochs |
| `Scopes` | Library | Fail-closed `uint8` capability bitmask (no bit implies another): `CONFIG (0x01)`, `OPERATOR (0x02)`, `PAYER (0x04)`, bits 3–7 reserved; `OWNER = 0x07` for the implicit EOA self-actor; `0x00` grants no protocol capability (policy grants) |

### Canonical Authenticators

| Contract | Algorithm |
|----------|-----------|
| `K1_AUTHENTICATOR` (built in, `address(1)`) | secp256k1 (ECDSA, EIP-2 low-s) |
| `P256Authenticator` | secp256r1 / P-256 (raw) |
| `WebAuthnAuthenticator` | secp256r1 / P-256 (WebAuthn / FIDO2) |
| `DelegateAuthenticator` | 1-hop account delegation: `delegateActorId(B, mask) = mask ‖ 0(11) ‖ B`, satisfied by any live actor on B holding every capability in `mask` |
| `ThresholdAuthenticator` | Weighted M-of-N multisig (1–48 weighted owners, threshold 1–255, ≤8 approvals, mixing canonical leaf authenticators) |

### Suggested Implementations (Optional)

EIP-8130 does not mandate any account bytecode or factory. This repository provides suggested reference implementations:

| Contract | Role | Description |
|----------|------|-------------|
| `KeystoreAccountFactory` | Suggested external factory | Deterministic CREATE2 factory deploying 45-byte EIP-1167 proxies whose constructor initializes actors via `Keystore.initializeAccount` |
| `DefaultAccount` | Suggested reference account | Reference account with `execute` / `executeBatch`, ERC-1271 (`isValidSignature`), and policy grants for external callers (`executeByPolicy`) stored as scope-`0x00` Keystore actors (`actorId = grantId`, `authenticator = policy`, 1 slot per grant) |
| `SessionPolicy` | Example policy (unaudited) | Per-token spend caps and call/selector/recipient allowlists driven through `DefaultAccount.executeByPolicy` |
| `RecurringAllowance` | Policy library (unaudited) | Reusable per-period spend-limit accounting for policies |

## Build & Test

```shell
forge build --sizes
forge test -vvv
forge fmt --check
```

## License

MIT
