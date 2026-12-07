# Policies (1-Slot Keystore Records + Stateless Account Execution)

Policies combine **1-slot Keystore authorization** (`Keystore.POLICY_AUTHENTICATOR` + `Scopes.POLICY` + normative
`uint48 expiry`) with **stateless account-layer execution** (as illustrated in the suggested reference
[`DefaultAccount`](../accounts/DefaultAccount.sol)).

`DefaultAccount` holds **zero persistent storage** (no `authorizedGrants`, no `revokedGrants`), and `calls` calldata
carries **zero signatures** (preserving rollup calldata compression and post-quantum STARK witness separation).

## Flow

1. **Off-chain `0x03` authorization (0 upfront transactions).** A `CONFIG` key signs a `SignedAccountChanges` batch
   authorizing `actorId = computePolicyActorId(caller, grant)` under `POLICY_AUTHENTICATOR` with `Scopes.POLICY` and
   optional `uint48 expiry`. Because `expiry` lives in `Keystore.ActorConfig.expiry` rather than `actorId`:
   - Expired policy actors are **protocol-prunable**.
   - Renewing a recurring grant (e.g., `$10/mo for another 12 months`) with the same parameters **overwrites the exact
     same slot** in both `Keystore` and `SessionPolicy`.
2. **Use (`executeByPolicy`).** The authorized `caller` (session key, sub-account, or subscription service) submits an
   `AA_TX_TYPE` transaction as `tx.sender = caller`:
   - On first use, `account_changes` includes `[0x03, account, channel, sequence, updates, auth]` (try-apply: skipped
     if already landed).
   - `calls` invokes `account.executeByPolicy(grant, callData)` with zero signatures in calldata (`grant` contains only
     `{ policy, salt, policyData }` since `caller` is derived directly from `msg.sender`).
   - `DefaultAccount` computes `actorId = computePolicyActorId(msg.sender, grant)`, checks
     `KEYSTORE.getActorConfig(address(this), actorId)` (requiring `POLICY_AUTHENTICATOR`, `Scopes.POLICY`, and unexpired
     liveness), runs `IPolicy.onExecute`, forbids calls targeting `address(this)` or `KEYSTORE`, and guards against
     reentrancy.
3. **Surgical revocation (`delete`).** A `0x03` / `applySignedAccountChanges` revoke deletes `_actors[actorId][account]`
   back to zero with **zero tombstones**.

## Contracts

| Contract | Role |
|----------|------|
| `IPolicy` | Interface: `onExecute(grantId, caller, policyData, callData) → (calls, postData)` + `onPostExecute(grantId, postData)`. |
| `Policy` | Base hook forwarding `msg.sender` as `account`. |
| `SessionPolicy` | Example (unaudited) session-key & subscription policy combining target/selector/recipient allowlists and per-token / native-ETH spend limits. |
| `RecurringAllowance` | Periodic-allowance accounting library used by `SessionPolicy`. |
