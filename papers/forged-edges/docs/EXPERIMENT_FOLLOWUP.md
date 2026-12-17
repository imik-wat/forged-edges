# E17: post hoc checks of the matched removal, the related pairs and the system addresses on Base

Status: post hoc, written on 9 December 2026. An earlier check computed parts of these quantities
from the released pair lists:
- the address share of E13 under three schemes of nine degree classes;
- the no-forged comparison on Arbitrum One and Optimism with the related forged pairs kept;
- the Base pairs with an address below 0x10000.

Those outcomes were known before this document was written. Every part below is therefore a
description, not a test, and the paper reports each one as post hoc. This document fixes the parts,
the schemes and the rules before the code of record runs, and is committed before that run.

Script: `scripts/followup_checks.py`. Output: `results/followup_<chain>_w<from>-<to>.json`, one per
chain (Arbitrum One, Optimism, Base). Offline, except that nothing is fetched at all: Base part 2
reads the Transfer corpus on disk.

## 1. Classes of the matched removal (E13)

The draws are those of E13 (`scripts/reference_checks.py`, design `EXPERIMENT_REFERENCE.md`):
- R = 1,000 draws, seed 20261204, the frame's pair order;
- each draw removes from the candidate pairs, instead of the forged pairs, as many non-forged pairs
  from each stratum as the forged pairs hold there;
- each draw is compared with the raw output.

The stratum of a pair is the pair of classes of the owner's out-degree and the spender's in-degree
among the candidate pairs, both classed by the same scheme. A scheme is given by the upper ends of
its classes; the last class is open.

| Scheme | Classes |
|---|---|
| design | 1, 2-10, >10 |
| exact | 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, >10 |
| A | 1, 2, 3, 4-5, 6-10, 11-20, 21-50, 51-100, >100 |
| B | 1, 2, 3-4, 5-8, 9-10, 11-16, 17-32, 33-64, >64 |
| C | 1, 2, 3, 4, 5-10, 11-30, 31-100, 101-1000, >1000 |
| above | 1, 2-10, 11-20, 21-50, 51-100, 101-1000, >1000 |

Schemes A, B and C are those of the earlier check. Exact splits only below the limit, and
above splits only above it.

- **Design scheme.** It must reproduce the E13 artefact of the chain exactly: for every share, p,
  the median, the 95% quantile and the maximum of the draws, the readings of the draws and the
  forged pairs by stratum. If it does not, the run fails. A run of record uses the draws and the
  seed of E13; a development run with other draws records that the check was not made.
- **Infeasible schemes.** A scheme with a stratum that holds fewer non-forged pairs than forged
  ones is reported as infeasible, with that stratum, and not coarsened.

Recorded per draw:
- the pairs that the draw brings back under the limit (kept in the draw's output, not in the raw
  output);
- the three shares and the reading;
- the entities of the raw output that hold a kept pair among the removed ones.

Recorded once for the forged removal: the pairs it brings back, and the entities it touches.

Per share, p = (1 + m) / (R + 1), with m the number of draws whose share is at least the observed
one. The label "exceeds matched removal" (p at most 0.05) is a description, as in E13.

## 2. Related forged pairs

The no-forged comparison (raw output against the output without forged pairs) is repeated with the
forged pairs whose sender class (`forged_senders.py`, k = 4) is related counted as not forged. A
second comparison counts only the poisoning ones as forged.

Source of the class on each chain:
- **Arbitrum One and Optimism.** From the released pair lists, joined by pseudonym with the release
  key, as E13 reads the poisoning class. Digest, size and class of each list are checked.
- **Base.** Computed by `export_pairs.fs_columns` from the Transfer corpus on disk. That function
  checks its groups against the artefact of record of `forged_senders.py`.

Recorded: the forged pairs and those in the raw output by class, each comparison, and its reading.

## 3. System addresses on Base

On Arbitrum One and Optimism, `special_accounts.py` asked which candidate pairs name an address
below 0x10000 that the account cache classes as an active EOA. On Base the frame's columns
`owner_below_0x10000` and `spender_below_0x10000` give the same.

Recorded:
- the pairs by role (owner, spender, both) and by class;
- those kept in the raw output at the limits 5, 10, 20 and 50;
- the comparisons raw against no-forged and raw against owner-caused at each limit, with and without
  those pairs;
- the comparisons whose moves / small / barely label differs between the two.

## 4. Forged records by token

For each chain: the forged records and the forged pairs by registry token (symbol from
`analysis/config/tokens.json`), and the forged pairs of each token in the raw output. A forged
record of a token outside the registry, if any, is counted and listed without a symbol. Every forged
pair must have a forged record; if one does not, the run fails.

## 5. The listed variant of E8 against the main no-forged arm

On Arbitrum One and Optimism, take the restricted heuristic with E when the listed tokens are
trusted (frame column `e8_listed`, owner-caused).

- **Reproduction.** Its comparison with the no-forged arm formed with the same listed classes must
  reproduce `loss_at_the_limit_of_ten.listed.comparison` of the E8 artefact. If it does not, the run
  fails.
- **Main arms.** Recorded: its comparison with the no-forged arm of the attribution classes, and
  with the primary no-forged arm of E8.

## 6. Pilots

A description of the three pilot artefacts of Arbitrum One:
- `self_authorization` from blocks 443,000,000 and 472,000,000;
- `approval_attribution` from block 443,000,000.

Recorded for each: the window, the chunks used, the candidate pairs, the pairs kept by the raw
output, the readings of the two bounds, and the verdict. No number of a pilot enters any other
result.

## Validation

The run fails on any of:
- the E13 reproduction (part 1);
- the E8 listed reproduction (part 5);
- the checks of the released lists and of `fs_columns` (part 2);
- the frame digest;
- a no-forged comparison or a kept-pair count of the raw output that differs from the attribution
  artefact.
