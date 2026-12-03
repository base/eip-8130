# Policies (Account-Storage Policy Grants)

Policies in EIP-8130 live at the **account layer**, not inside `Keystore`.

`Keystore` stores only core account actors (`ADMIN`, `OPERATOR`, `SPONSOR`). Restricted session keys, recurring
spend limits, and subscription/pull authorizations live in **account-owned storage** (as illustrated in the suggested
reference [`DefaultAccount`](../accounts/DefaultAccount.sol)).

## Flow

1. **Off-chain JIT authorization (0 transactions until first use).** An `ADMIN` key signs a
   `DefaultAccount.PolicyGrant` (`computePolicyGrantId(grant)`) through `Keystore.validateSignature` (supporting both
   Local and Multichain signatures).
2. **Use (`executeByPolicy`).** The authorized `caller` (or anyone, for an open grant with `caller == address(0)`)
   invokes `account.executeByPolicy(grant, adminSig, callData)`.
   - On first use, `DefaultAccount` verifies `adminSig` via `Keystore.validateSignature` (requiring `Scopes.ADMIN`),
     marks `authorizedGrants[grantId] = true` in ERC-7201 account storage, and executes the policy.
   - On subsequent uses, `adminSig` may be omitted (`""`).
   - `DefaultAccount` enforces `caller`, `validAfter`, `validBefore`, reentrancy protection, and blocks policy-returned
     calls targeting `address(this)` or `KEYSTORE`.
3. **Surgical revocation (`revokePolicy`).** An admin caller invokes `account.revokePolicy(grantId)` to permanently
   revoke one specific grant (even before its JIT signature has ever landed onchain) without affecting any other
   grants or bumping any Keystore sequence.

## Contracts

| Contract | Role |
|----------|------|
| `IPolicy` | Interface: `onExecute(grantId, caller, policyData, callData) → (calls, postData)` + `onPostExecute(grantId, postData)`. |
| `Policy` | Base hook forwarding `msg.sender` as `account`. |
| `SessionPolicy` | Example (unaudited) session-key policy combining target/selector/recipient allowlists and per-token / native-ETH spend limits. |
| `RecurringAllowance` | Periodic-allowance accounting library used by `SessionPolicy`. |
