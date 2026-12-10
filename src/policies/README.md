# Policies (Keystore Policy Grants)

Policies let an account authorize an **external caller** (session key, sub-account, or subscription service) to run
policy-checked calls from the account. A grant is an ordinary Keystore actor on the account with scope `0x00`, so
it carries no protocol capability (it cannot originate, pay, sign, or change configuration). Its `actorId` commits to
the caller and the policy, its `authenticator` field holds the policy address, and its expiry is enforced and
prunable like any other actor. The suggested reference [`DefaultAccount`](../accounts/DefaultAccount.sol) interprets
these records.

## Flow

1. **Install.** The account's `CONFIG` actor signs a `SignedAccountChanges` batch (or an `AA_TX_TYPE` `0x03` entry)
   containing `ActorUpdate{ actorId: computeGrantId(caller, grant), authenticator: grant.policy, expiry, scope: 0 }`
   (`DefaultAccount.grantActorUpdate` builds it). Renewing a recurring grant (e.g., `$10/mo for another 12 months`)
   with the same parameters **overwrites the exact same slot** in both the Keystore and `SessionPolicy`.
2. **Use (`executeByPolicy`).** The caller submits its own transaction (`tx.sender = caller`) invoking
   `account.executeByPolicy(grant, callData)` with zero signatures in calldata (`grant` contains only
   `{ policy, salt, policyData }` since `caller` is derived from `msg.sender`). `DefaultAccount` recomputes `grantId`,
   checks that `KEYSTORE.getActorConfig(account, grantId).authenticator == grant.policy` (all-zero once revoked or
   expired), runs `IPolicy.onExecute`, forbids calls targeting `address(this)` or `KEYSTORE`, and guards against
   reentrancy.
3. **Revoke.** A `CONFIG`-signed update with the same `actorId` and `authenticator = address(0)` deletes the slot.
   An expired grant needs no revocation: it is dead on read and reclaimable by protocol pruning.

## Contracts

| Contract | Role |
|----------|------|
| `IPolicy` | Interface: `onExecute(grantId, caller, policyData, callData) → (calls, postData)` + `onPostExecute(grantId, postData)`. |
| `Policy` | Base hook forwarding `msg.sender` as `account`. |
| `SessionPolicy` | Example (unaudited) session-key & subscription policy combining target/selector/recipient allowlists and per-token / native-ETH spend limits. |
| `RecurringAllowance` | Periodic-allowance accounting library used by `SessionPolicy`. |
