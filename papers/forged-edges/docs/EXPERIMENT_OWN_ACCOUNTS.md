# E12: injection through accounts the injector controls (channel O) (design)

Status: fixed on 2026-12-04. Nothing below has been run,
and no quantity of channel O has been computed on any chain. This version is committed and
timestamped (OpenTimestamps, `EXPERIMENT_OWN_ACCOUNTS.md.ots`), and the anchor is awaited before
the first run. After that, only operational parameters may change, and any change is recorded in
the script header and in section 8.

## 1. Question

Proposition 2 of the formal core states how many records a stranger needs to change the output of
the heuristic when every injected record is an act of an account that the stranger controls
(channel O). Such records carry evidence of an act of their owner, so the restricted heuristic
admits them. E7 tested channels S and T only, where the restricted heuristic is unchanged by
construction. E12 asks:

1. Do the counts of Proposition 2 hold on the candidate pairs of the runs of record, for the raw
   heuristic and for the restricted heuristic under $E^{-}$ and under $E$?
2. How many entities and kept pairs of each output are open to such a change, and at what count?

## 2. Scope

Arbitrum One and Optimism, the windows of record of E8 (`undecided_pairs_<chain>_w0-*.json`), the
limit of ten. Base has no E8 artefact, so the restricted heuristic is not defined there. Offline:
nothing is sent to any chain.

## 3. Method

### 3.1 What is acted on

The candidate pairs rebuilt by `export_pairs.rebuild` (offline caches; every column checked against
its artefact of record before use). Three arms over the same node ids:

- raw: every candidate pair;
- E: the pairs whose class after R1, R3 and F1 (`e8_primary`) is owner-caused;
- E-minus: the pairs of E without those whose only evidence is `allowance_spent`
  (`w1_allowance_spent_only`).

Before any injection, the outputs of E and of the no-forged arm must reproduce
`loss_at_the_limit_of_ten` of the E8 artefact, or the run stops.

### 3.2 Channel O

A record of channel O is an Approval whose owner is a placeholder: a fresh account outside the
candidate set, classed as an active EOA, not a labelled exchange, controlled by the injector, who
sends the approval from it. Its spender is any account that is not a labelled exchange. The record
is an act of its owner ($E_{\mathrm{sent}}$; with a positive value of a registry token also
$E_{\mathrm{pos}}$), so all three arms and every filter of E11 admit it. One record adds one pair.

### 3.3 Changes and the prescribed counts (Proposition 2)

On an arm with candidate set $P$, $L = 10$, $\mathrm{in}(v)$ the in-degree of $v$ in $P$:

- remove a kept pair $(o, s)$: $k = L + 1 - \mathrm{in}(s)$ records $(q_1, s), \dots, (q_k, s)$;
- attach or merge, $X$ and $Y$ as in E7: if $L \ge 2$ and some $x \in X$ and $y \in Y$ have
  $\mathrm{in} \le L - 1$ and are not labelled exchanges, the two records $(q, x), (q, y)$ with the
  smallest such ids; otherwise not achievable. No injection of one record joins.

### 3.4 Sample and checks

Per arm, cases drawn by `injection.sample_cases` on that arm's own output (strata and size of E7,
1,000 cases per change and stratum, fewer where a stratum is smaller), seed 20261204.

- sufficiency, every case: the prescribed injection is added and `self_authorization.heuristic` is
  run again on the arm; the change must appear, and the local evaluator of `injection.Base` must
  agree;
- minimality, as in E7: join cases with entities of at most ten members and removals with
  $k - 1 \le 3$; every injection of fewer records over the moves of channel O (owners among
  $k - 1$ placeholders, spenders among the target nodes and the placeholders) is evaluated, and
  none may produce the change; for a case marked not achievable, every injection of up to three
  records;
- the counts of each case are compared with the formulas of 3.3.

### 3.5 Census (no reading)

Per arm: the share of output entities that have a member with $\mathrm{in} \le L - 1$ that is not
a labelled exchange (any two such entities can be joined with two records); the distribution of
$k$ over the kept pairs, and the share with $k \le 2$.

## 4. Readings, fixed before the first run

G-O passes on an arm and chain if no case fails sufficiency, every count equals the formula of
3.3, no checked case fails minimality, and no case marked not achievable has an injection of up to
three records that produces the change. A failure means that Proposition 2 or the code is wrong; it
is reported as such and the formulas are not changed after the run. No reading is attached to the
census.

## 5. Validation, tests, re-derivation

Unit tests on synthetic graphs for the prescriptions, the moves of channel O and the census, before
the first run. An independent re-derivation (`verification/rederive_own_accounts.py`, standard
library and numpy only, no import of the scripts) reruns every evaluation from the arms and cases
written outside the repository and must agree in every case.

## 6. Outputs

`results/own_accounts_<chain>_w<from>-<to>.json`: manifest (code digests, design digest, inputs),
validation, per arm the counts of 3.4 by change and stratum, the census, the reading. The cases
with node ids go to a file outside the repository, whose SHA-256 enters the artefact.

## 7. What E12 cannot show

No transaction is sent, so nothing is measured about funding the fresh accounts, their cost or
their trace. The census counts what an injector could change, not what anyone changed. Records that
an owner is induced to send (approval phishing) are acts of the owner and are outside this design.

## 8. Changes to this design

None.
