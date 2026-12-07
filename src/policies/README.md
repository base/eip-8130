# Policies (Account-Installed Grants)

Policies let an account authorize an **external caller** (session key, sub-account, or subscription service) to run
policy-checked calls from the account. The Keystore holds only the account's own actors (`CONFIG`, `OPERATOR`,
`PAYER`); grants for external callers live in account storage, as illustrated by the suggested reference
[`DefaultAccount`](../accounts/DefaultAccount.sol).

## Flow

1. **Install (`installGrant`).** The account installs `grantId = computeGrantId(caller, grant)` with an optional
   `uint48 expiry` in one 1-slot record (ERC-7201 namespace `eip8130.DefaultAccount.grants`). Installation is an
   account call: an `AA_TX_TYPE` transaction from the account (self-paid or sponsored), or a direct call from a live
   operational k1 actor. Renewing a recurring grant (e.g., `$10/mo for another 12 months`) with the same parameters
   **overwrites the exact same slot** in both `DefaultAccount` and `SessionPolicy`.
2. **Use (`executeByPolicy`).** The caller submits its own transaction (`tx.sender = caller`) invoking
   `account.executeByPolicy(grant, callData)` with zero signatures in calldata (`grant` contains only
   `{ policy, salt, policyData }` since `caller` is derived from `msg.sender`). `DefaultAccount` recomputes `grantId`,
   checks the record is installed and unexpired, runs `IPolicy.onExecute`, forbids calls targeting `address(this)` or
   `KEYSTORE`, and guards against reentrancy.
3. **Revoke (`revokeGrant`).** Deletes the record back to zero with no tombstones.

## Contracts

| Contract | Role |
|----------|------|
| `IPolicy` | Interface: `onExecute(grantId, caller, policyData, callData) → (calls, postData)` + `onPostExecute(grantId, postData)`. |
| `Policy` | Base hook forwarding `msg.sender` as `account`. |
| `SessionPolicy` | Example (unaudited) session-key & subscription policy combining target/selector/recipient allowlists and per-token / native-ETH spend limits. |
| `RecurringAllowance` | Periodic-allowance accounting library used by `SessionPolicy`. |
