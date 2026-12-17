# E19: the matched removal with controls of the same token, event and sender concentration

Status: post hoc, written on 16 December 2026. E13 and E17 match the
control pairs on degrees only. The forged pairs also share a kind of token (registry tokens), a kind of
event (zero-value Approval records) and senders that name many owners, and each of these could set
them apart from the controls. This document fixes the variants, the matching, the rule for cells that
are too small and the readings before the code of record runs, and is committed before that run.

Script: `scripts/matched_controls.py`. Output: `results/matched_controls_<chain>_w<from>-<to>.json`,
one per chain (Arbitrum One, Optimism, Base).

## What was known when this was written

- First draws from the released lists (1,000 draws, seed 20261204). Address share on Arbitrum
  One: 2.968% observed; E13 median 2.235%, p 0.001; with classes of spender concentration 2.362%,
  p 0.001; with controls that hold a zero registry Approval 3.097%, p 0.801. Base: 9.200% observed; E13
  4.531%, p 0.001; with spender concentration 4.575%, p 0.001.
- A repetition of the third one on Arbitrum One (address share p 0.801, pair and entity shares 1.000).
- On Optimism too few controls hold a zero registry Approval, and too few hold a record of the same
  token in five of the 16 cells of stratum and token.
- Every forged record was sent by the spender it names. In a sample of 591 transactions of class A
  records on Optimism, 265 of 600 records were sent by the spender.

Nothing was known of M2, M3 or any variant with the token on Arbitrum One and Base. The part is a
description, not a test, and the paper reports it as post hoc.

## Data

For every candidate pair, every Approval record of ERC-20 form in the window: token, zero or positive
value, registry token or not, transaction. Read again from the Approval logs on disk
(`scripts/pair_records.py`). The sender of a record is the `from` field of its transaction. It comes
from the receipts and transactions on disk and otherwise from HyperSync, looked up by hash. Checks:

- every candidate pair has a record, and the class bits of its records equal the released column
  `record_forms`;
- the block of a looked-up transaction equals the block of its log;
- 200 looked-up senders per chain are asked again from a public endpoint; one difference stops the run;
- no sender may be missing;
- every forged record was sent by the spender it names (attribution artefact).

Ethereum is left out: removing the forged pairs there changes less than 1% of every share.

## Attributes of a pair

- **D, degrees.** The stratum of E13: classes 1, 2-10 and above 10 of the owner's out-degree and of the
  spender's in-degree among the candidate pairs. Always matched.
- **T, token.** The token with most records of the pair; a tie goes to the lowest token
  pseudonym (see Replication).
- **S, sender concentration.** For a sender, the number of distinct owners named by the records it
  sent, over all records of the candidate pairs. For a pair, the largest value among the senders of
  its records. Classes 1, 2-10 and above 10, as for the degrees.
- **Z, event.** Only controls with a zero-value Approval record of a registry token. With T, the token
  of every pair is then taken among its zero-value registry records.

## Variants

Every subset of T, S and Z beside D: M0 (E13), M1 (T), M2 (S), M3 (T and S), and the same four with Z.
Z was drawn before this document (see above).

## Draws

As E13: R = 1,000 draws, seed 20261204, reset for every variant. A draw removes from the candidate pairs,
instead of the forged pairs, as many other pairs from each cell as the forged pairs hold there, and is
compared with the raw output. Cells are drawn in ascending order of stratum, token pseudonym and
sender class. The pairs are in the order of the released lists, so M0 must reproduce the design scheme of
`results/deposit_order_<chain>_*.json` exactly; otherwise the run fails.

## Cells that are too small

A cell with fewer other pairs than forged ones cannot be matched. Its forged pairs are left out of the
comparison as a whole: they stay in the candidate pairs, in the observed removal as in the draws. The
observed shares are then those of removing only the covered forged pairs. Reported for every variant:
the cells, the cells that are too small, the covered forged pairs, the covered forged pairs among those
of the raw output, and the smallest ratio of other to forged pairs in a covered cell.

A variant is **full** if every cell is covered, **partial** if at least 90% of the forged pairs of the raw
output are covered, and **not feasible** otherwise. No share of a variant that is not feasible is read
or printed in the paper.

## Recorded

Per variant and share (pairs, addresses, entities): the observed value, the median and the 2.5% and
97.5% quantiles of the draws, p = (1 + m) / (R + 1) with m the draws at or above the observed value,
and the label of E13 ("exceeds matched removal" if p is at most 0.05). Also the readings of the draws
and the pairs they bring back under the limit.

## Readings

1. The address share is the only one that exceeds the matched removals in E13 (Arbitrum One and Base).
   On each of the two chains it **holds under a variant** that is full or partial if it still exceeds,
   and **does not hold** otherwise. If it does not hold under one or more variants, the paper says that
   it depends on the choice of controls and names them.
2. For a partial variant the paper says which share of the forged pairs is covered.
3. A pair or entity share that exceeds under some variant is reported.
4. No variant is called the right one. A control that shares more attributes with the forged pairs
   asks a narrower question: M0 asks whether forged pairs differ from pairs of the same degrees, Z
   whether they differ from other pairs with a zero-value record.

Clarified once before any run: ties and the order of the cells use the token pseudonym, not the
contract address, so that the lists alone give the same draws; and the run reads those lists.

## Replication

A pseudonymised companion list per chain gives every distinct (owner, spender, token, transaction sender,
registry token, zero value) of the candidate pairs with its number of records. Tokens and senders get
keyed pseudonyms; a sender that is an owner or a spender keeps the same pseudonym. The run of record reads
only these lists and the main lists. `verification/rederive_matched_controls.py` recomputes every variant from the lists alone, without the scripts of the
run, and its output must agree with the result files.
