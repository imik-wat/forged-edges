# E14: post hoc checks of agreement, evidence, account abstraction, labels and the degree limit (design)

Status: fixed on 2026-12-05. Nothing below has been run, with one exception stated in section 8: before this
design was written, the number of kept pairs of the raw output whose two accounts carry a public
label was looked at (one pair on Arbitrum One, one on Optimism). No other quantity named here has
been computed, apart from the counts that the artefacts of record already publish. All parts are
added after the results of E1 to E13 were known and are reported as such. This version is
committed and timestamped (OpenTimestamps, `EXPERIMENT_REVIEW_CHECKS.md.ots`), and the anchor is
awaited before the first run. After that, only operational parameters may change, recorded in the
script header and in section 10.

## 1. Questions

1. Agreement: how far apart are the raw, no-forged and restricted outputs when measured by the
   adjusted Rand index and by pairwise precision and recall over addresses, which weigh entities by
   size? What do the nine p-values of the E13 null comparison give after a Holm correction?
2. The route through $E_{\mathrm{sent}}$: how many pairs of the restricted arm rest only on records
   of transactions the owner sent whose emitter is outside the token registry, and how does the
   restricted output change if such records do not count?
3. The permit evidence: how many pairs of the restricted arm need $E_{\mathrm{sig}}$, and how many of
   those rest only on permits of tokens outside the registry or on permits of zero value? How does
   the restricted output change without them?
4. Delegated code: how does the restricted output change without $E_{\mathrm{code}}$?
5. Account abstraction: how many forged records come from transactions of type 4 (EIP-7702) or from
   transactions sent to an ERC-4337 entry point, and how many owners and spenders of forged pairs
   held a delegation designator when their kind was looked up?
6. Public labels: on pairs whose two accounts carry a public label, how often does each arm join
   accounts with one label and how often accounts with different labels?
7. The degree limit: does applying the limit again to the kept pairs change any output?

## 2. Scope

Arbitrum One, Optimism and Base, the windows of record, the limit of ten, the frames of
`pair_frame.py` (candidate pairs and columns as rebuilt by `export_pairs.rebuild`, checked against
the artefacts of record). Parts 2 to 4 need the E8 columns and run on Arbitrum One and Optimism
only. Offline, except the code lookup of section 6.

## 3. Arms and comparison

The arms are those of `reference_checks.arm_masks` (raw; no_forged; owner_caused; and with E8,
no_forged_primary, E, E_minus). Outputs by `self_authorization.heuristic`, comparisons by
`self_authorization.compare` with its three shares and reading words. "The restricted arm" is
E_minus. Evidence is evaluated per record from the frame's rows as in `evidence_kinds.pair_evidence`:
a record has $E_{\mathrm{sent}}$ if its class is owner sent, $E_{\mathrm{sig}}$ if its flag R1 is
set, $E_{\mathrm{code}}$ if its flag R3 is set. A pair with a positive registry record has
$E_{\mathrm{pos}}$ and stays in every variant. Before any variant is formed, the script checks that
the per-record evidence reproduces E_minus exactly.

## 4. Agreement (question 1)

For each pair of arms (raw, no_forged), (raw, owner_caused) and, with E8, (no_forged_primary,
E_minus): the addresses in the union of the two outputs, each address outside one output a
singleton there. Reported: adjusted Rand index; pairwise precision and recall, taking the second arm
as the reference (pairs of addresses in one entity of the first arm that are also in one entity of
the second, over those of the first; and the converse over those of the second). No reading.

Holm: the nine p-values of `results/reference_<chain>_*.json` (three chains, three shares) are
adjusted by Holm's method. Reading per share and chain: "exceeds matched removal after correction"
if the adjusted p is at most 0.05, "does not exceed" otherwise.

## 5. Variants of the restricted arm (questions 2 to 4)

- V_sent_registry: E_minus, but a record counts for $E_{\mathrm{sent}}$ only if its token is in the
  registry.
- V_sig_registry: E_minus, but a record counts for $E_{\mathrm{sig}}$ only if its token is in the
  registry and its value is not zero.
- V_no_code: E_minus without $E_{\mathrm{code}}$.

For each variant: the number of pairs of E_minus it drops and how many of them are kept in the
E_minus output; the comparison of the variant with E_minus and with no_forged_primary (shares and
reading words). Counts reported beside them: pairs of E_minus whose only evidence is
$E_{\mathrm{sent}}$ on records of tokens outside the registry; pairs whose only evidence is
$E_{\mathrm{sig}}$, split by registry and by zero value of the signed record. No reading beyond the
words of the comparison rule.

## 6. Account abstraction (question 5)

From the transaction bodies in `data/transactions/<chain>.jsonl` (the cache of record, read only):
for the forged records, the number whose transaction has type 0x4, and the number whose transaction
was sent to an ERC-4337 entry point (v0.6 `0x5ff137d4b0fdcd49dca30c7cf57e578a026d2789`, v0.7
`0x0000000071727de22e5e9d8baf0edac6f37da032`, v0.8 `0x4337084d9e255ff0702461cf8895ce9e3b5ff108`).
Records whose body is not in the cache are counted as "no body". The account-kind cache of record
keeps only the kinds contract, active and inactive, so designators are looked up at the time of the
run: the probe call of `account_status.ask_probe`'s program (code size and first three code bytes of
up to 1,000 addresses per call, with the chain's canary), on the endpoints of `account_status`, for
every owner and spender of a forged pair. An account holds a delegation designator if its code size
is 23 and its code starts with `0xef0100`. Accounts no endpoint answered for are counted as
unanswered. Counts at lookup time, no reading.

## 7. Degree limit (question 7)

For each arm, `heuristic` applied to the kept pairs of its output must return the same kept pairs
and entities. Reported as "idempotent" or, if it fails for some arm, the arm and the difference.

## 8. Public labels (question 6)

Labels: `data/labels/eth-labels/accounts.csv` (all chains: an externally owned account has the same
key on every chain) and `data/labels/etherscan-labels/arbiscan_combinedAccountLabels.json`, first
label per address, pinned by the SHA-256 in their `SOURCE.json`. For each arm: kept pairs with both
accounts labelled, with the same label and with different labels; entities holding addresses of
two or more labels. Reading, as for the Hop clusters in E13: "uninformative" if the raw output has
fewer than 30 such pairs. Looked at before this design: the raw output has one such pair on
Arbitrum One and one on Optimism, so the reading is known to be "uninformative" there.

## 9. Outputs

`results/review_checks_<chain>_w<from>-<to>.json` with the run status, the design and code hashes,
the frame hash and every count above. An independent recount of parts 2 to 6 from the frame, written
from this design alone, goes to `verification/`.

## 10. Changes

2026-12-05, before the anchor and before any run: section 6 looked up designators in the
account-kind cache, which does not keep them; it now asks the code at the time of the run. The
proof of the first version is kept as `EXPERIMENT_REVIEW_CHECKS.md.v1.ots`.

After the anchor: none yet.
