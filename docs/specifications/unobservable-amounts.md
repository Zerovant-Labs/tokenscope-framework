# Unobservable token amounts

> **Status: implements REPLACEMENT PROPOSALS adopted by the owner's delegate (X23, X24, S12).**
> The original briefs were not found. This follows the proposals in
> [replacement-proposals.md](../research/replacement-proposals.md), whose stated confidence is
> low to medium (X23), low (X24) and low (S12), and whose alternative readings are listed there.
> These are not recovered requirements and no ID is marked complete. Nothing here generates a
> proof, holds a key or recovers a confidential amount.

## The problem

A token account that carries `ConfidentialTransferAccount` holds part of its balance encrypted.
The account's public `amount` field is only the public part. Reporting that field as the
account's balance would let an amount check hold on evidence that is not there.

## What was built

| Item | Where | What it does |
| --- | --- | --- |
| Mint builder | `MintExt::ConfidentialTransferMint` | Initializes the mint with the payer as authority and no auditor key |
| Mint decoder | `confidential_mint_view` | Authority, auto-approve flag, whether an auditor key is set |
| Account decoder | `confidential_account_view` | Approval, whether a key is set, the two credit flags and the pending-credit counters. Encrypted balances are not decoded |
| Flow kind | `UNOBSERVABLE_BALANCE_KIND` (`balance_unobservable`) | The generic adapter reports a token account with the extension, or undecodable account data, under this kind instead of `balance` |
| Built-in invariants | `INV-ACCT/SOLV/CONS/CUST/ZERO/DILUT/SYMM-001` | A step with such a flow is not applicable, with the recorded reason "a token amount in this step is confidential and not observable, so no amount check can hold" |
| Batch checks | `CheckSpec` quantities of kind `balance` | A quantity on such an account cannot be evaluated and reports that. A missing flow no longer reads as "nothing changed" for it |

Decoders return `Ok(None)` only for a decoded account without the extension. Undecodable
data is an error and is treated as unobservable, never as absent.

## Rules

1. An unobservable amount is never `held`, and never `violated` either. It is not applicable
   with a reason, so the position counts as a gap in the required-property catalog.
2. Absence of the extension is established from the decoded extension list, not from a failed lookup.
3. The public part of the balance remains in the flow's before and after. It is not treated as the total.

## Observed on the pinned identity

All results are for the identity in [supported-extensions.md](../supported-extensions.md#extension-inventory-x25).

* A mint with `ConfidentialTransferMint` still mints and transfers public balances.
* `Reallocate` for `ConfidentialTransferAccount` reserves space but does not list the extension.
  Listing needs `ConfigureAccount`, which needs a zero-knowledge proof. A runtime-produced
  account carrying the extension is therefore out of reach, so the account decoder and the
  adapter tests use a **synthetic** account assembled with the interface's own types.
* The three interface-only combination rules are rejected by the runtime with `InvalidExtensionCombination` (51).

## Not covered

* The escrow observation model keeps a single public vault amount. It has no flow kind and no
  owned fixture combines it with a confidential account. This work does not change it.
* `RECON-001` reads `reserve`, `liability` and `protocol_fee` flows only, so it is not affected.
* No confidential transfer, deposit, withdrawal, fee or mint-burn behavior is observed or claimed.
* The ElGamal key and ciphertext values in the X24 probes are all-zero placeholders. Acceptance of a
  placeholder says nothing about acceptance of a real key.
