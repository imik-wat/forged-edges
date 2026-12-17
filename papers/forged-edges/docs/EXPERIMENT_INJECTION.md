# E7: injection into the corpus, and the cost of a record

Status: design, fixed on 2026-11-19 before any code of this experiment was written. A change after
that date is a new commit with a stated reason, never an edit in place.

## 1. Questions

1. How many records written by someone other than the named owner does it take to change the
   output of the self-authorization heuristic (Victor, FC 2020, Section 5.3, as implemented in
   `scripts/self_authorization.py`) in three ways: an address joins an entity, two entities
   become one, a kept pair leaves the output?
2. Are those minimum counts the ones the formal core predicts? This is
   check G4.
3. Is the heuristic restricted to owner-caused records (`owner_caused` arm of
   `scripts/approval_attribution.py`, C4) unchanged by every injection?
4. What does one such record cost, by the fees of the transactions behind the forged pairs that
   are in the output of the run of record?

## 2. Scope and constraints

- Offline only. Injection acts on the candidate pair set of the run of record; no transaction is
  sent to any chain and no account is created.
- Arbitrum One, window 0 to 491,701,806, the run of record of 2026-11-18. Optimism with the same
  code, only after the replication reading of the attribution on Optimism is known.
- The artefacts hold counts and distributions. No list of real addresses, entities or
  transactions is written into the repository; the per-transaction table of the fee script is
  kept beside the runs on the external drive.

## 3. Injection

### 3.1 What is acted on

The candidate pairs are rebuilt with `self_authorization.candidates` from the account-kind cache
(offline) and the pair classes with the functions of `approval_attribution.py` from the receipt
cache (offline). The rebuilt counts must equal those of
`results/approval_attribution_arbitrum-one_w0-491701806.json`; any difference stops the run.

An injected record adds one pair to the candidate set with class `forged` (channel S) or
`unresolved` (channel T). New accounts that the injection needs are placeholder nodes appended to
the node numbering; they are active EOAs and not exchanges by assumption, and they never collide
with a real node (a collision raises). Real addresses are never written as placeholders.

### 3.2 Channels (what a record may name)

- S, standard token: a zero-value `transferFrom` on a registry token. The Approval it produces
  names any owner and, as spender, the account that sent the call. So the owner may be any real
  node and the spender is a placeholder.
- T, a token contract of the injector's own: the contract may emit an Approval naming any owner
  and any spender, real or placeholder.

Each record adds exactly one pair. A record that repeats a pair already present adds nothing and
is not counted.

### 3.3 Arms evaluated after each injection

`raw` (the heuristic as published), `owner_caused`, and the two baselines of E11 when they exist:
drop zero-value Approval records, and the state-change check. An arm receives the injected pairs
that its own rule admits: `raw` all of them; `owner_caused` none (S pairs are forged, T pairs are
unresolved); the zero-value baseline drops S pairs and keeps T pairs of positive value.

### 3.4 The three changes, and the count

For each sampled case, the minimum number of records k, over both channels and separately per
channel, such that the `raw` output shows the change:

- attach: a sampled candidate address outside the output ends in the same entity as a sampled
  kept address;
- merge: two sampled entities of the output end in one entity;
- remove: a sampled kept pair is no longer kept.

The count k comes from the formula of the formal core, together with the injection the formula
prescribes (which records, on which nodes, through which channel). It is checked in two ways
(amended 2026-11-19, see section 8):

- sufficiency, in every sampled case: the prescribed injection is added to the full candidate
  set and the unchanged heuristic (`self_authorization.heuristic`) is run again; the change must
  appear;
- minimality, in the cases whose entities have at most ten members (strata 2 and 3 to 10): every
  injection of k - 1 records over the complete set of moves is tried, and none may produce the
  change. The set of moves is every record that the channel allows between the target nodes (the
  members of the entities involved, the outside address, or the two ends of the pair) and k - 1
  fresh placeholders. For entities of more than ten members only sufficiency is checked, and the
  artefact says so. For removal the exhaustive check runs only when k - 1 is at most 3 (an end of
  the pair already has at least eight partners); every other removal case gets sufficiency only,
  and the minimality of the removal formula rests on the formal core, which is checked by brute
  force on small instances.

"Not achievable" (the formula says no injection of any size produces the change, for example
because an address is already over a limit) is a value of its own, never a large number; in
those cases every injection of up to 3 records over the same set of moves is tried, and the
bound reached is reported. The artefact gives, per change and stratum, how many cases had each
check. The degree limits are applied in
one pass, as in the run of record (deviation S6); the artefact says so.

Also recorded for each case, without a reading: the kept pairs and the addresses that the minimal
injection removes from the output besides the target (collateral), and which channel attains the
minimum.

### 3.5 Sample

Fixed seed 20261119. Strata by entity size in the `raw` output: 2, 3 to 10, more than 10. Up to
1,000 cases per change and stratum (all cases when a stratum has fewer); attach cases also draw
the outside address uniformly among candidate addresses not in the output.

### 3.6 Readings, fixed before the first run

- G4 passes if, in every sampled case and for each channel, the prescribed injection produces the
  change (sufficiency) and, where it is checked, no injection of one record fewer does
  (minimality); for "not achievable", if no injection within the bound produces it. One failure
  fails G4; it is reported, and it is a defect of the formula or of the code, to be found before
  anything else is done with the experiment. The share of cases with a minimality check is
  reported beside the verdict.
- C4 holds on the sample if no injection changes the `owner_caused` output in any case.
- The formulas are written and checked by a reader who did not write them before the first run
  on real data. Until then the script may be built and tested on synthetic graphs only; a run on
  the corpus before that is a pilot, named `_PILOT`, and its counts are not results.
- The design is timestamped (OpenTimestamps) and the injection run waits until the proof is
  anchored in a block.

## 4. Cost of a record (a separate script)

- Population, primary: the transactions behind the forged pairs that are in the `raw` output of
  the run of record. Secondary: the transactions behind all forged pairs.
- Full receipts from a public endpoint, every one asked again from a second endpoint; any
  difference in a field that enters the fee raises. A receipt must carry the transaction hash
  asked for, succeed, and contain the forged record (log index, token, owner, spender, zero
  value), and its sender must be the record's spender.
- Fee in wei per chain rule: Arbitrum `gasUsed x effectiveGasPrice` (the L1 part is inside
  `gasUsed`, reported as `gasUsedForL1 / gasUsed`); OP Stack chains add `l1Fee`. An unknown chain
  raises.
- Fee per record = fee of the transaction / forged records of the population in it.
- Day of a transaction: UTC date of its block timestamp, asked from two endpoints, which must
  agree. USD at the daily close of a pinned Coinbase ETH-USD series
  (sha256 checked against its manifest); the Binance
  series is the cross-check and its deviation on the days used is reported. A day outside the
  series raises.
- Reported by calendar quarter and by year, and over all: count, quantiles 0.1, 0.25, 0.5, 0.75,
  0.9, minimum, maximum, mean and sum, in ETH and USD. The periods are fixed here, after an
  exploratory look at the fees on 2026-11-19 (not of record), and the artefact says so.
- A description, without a reading. The observed transactions are address-poisoning
  transactions of high gas use; their fees are evidence of what such a record has cost, not a
  minimum. The cost of a change in section 3 is reported as its count times this distribution, as
  a range.

## 5. Validation and tests

- Each script compares its pipeline with a plain-Python reference on small random graphs
  (brute force over every injection up to the bound for the search; recomputed fees from raw
  receipts).
- Negative tests: placeholder collision, an arm given a pair its rule refuses, a receipt without
  its record, a receipt that differs between endpoints, a day outside the price series, an
  unknown chain.
- Each artefact has a manifest (script hashes, git head, time) and a validation block; a failed
  check appends `_VALIDATION_FAILED` to the file name.
- An independent re-derivation that shares no code recomputes every count that carries a claim.

## 6. Outputs

- `scripts/forged_record_fees.py`, `tests/test_forged_record_fees.py`,
  `results/forged_record_fees_arbitrum-one_w0-491701806.json`.
- `scripts/injection.py`, `tests/test_injection.py`,
  `results/injection_arbitrum-one_w0-491701806.json`.

## 7. What this experiment cannot show

- That anyone has used such records on purpose against clustering.
- A minimum cost: the fees are those of transactions built for another purpose.
- Anything about the heuristic with the degree limit applied repeatedly, or with a limit other
  than ten (E9 varies the limit).
- Account kinds are the node's state on the day of the lookup; a placeholder is assumed to pass
  the active-EOA and exchange tests.
- Minimality for entities of more than ten members (section 3.4): there only sufficiency is
  checked.

## 8. Changes to this design

- 2026-11-19, before any code of the injection script: section 3.4 asked for a search that tries
  every injection of 1 to 12 records on the real graph and runs the heuristic after each. That
  cannot be done: for two entities of a few hundred members, two records already give hundreds of
  thousands of injections, and every run of the heuristic covers all 475,619 candidate pairs. The
  check of G4 is therefore split into sufficiency (every case) and an exhaustive minimality check
  (entities of at most ten members), and section 3.6 is restated to match. No reading changed in
  kind: one failure still fails G4, and C4 is unchanged. Nothing of the injection had been run.
- 2026-11-19, the same day and still before any injection code: for removal the formula gives
  k = 11 minus the larger degree of an end of the pair, usually 9 or 10 in small entities, and
  trying every injection of k - 1 records is out of reach. The exhaustive check of removal is
  therefore limited to k - 1 of at most 3, the bounded search for "not achievable" to 3 records,
  and the minimality of the removal formula is left to the formal core and its brute-force check.
  Attach and merge (k of 1 or 2) keep the complete check.
- 2026-12-03, before the run of record. Section 3.3 named two baselines of E11 "when they exist".
  They exist now (`scripts/defence_baselines.py`, artefacts of record for Arbitrum One and
  Optimism) and are four filters: `strict`, `no_zero_records`, `state_change` and
  `state_consistent`. Section 3.3 is extended to all four as follows.
  - The candidate pairs that each filter keeps are rebuilt offline with the functions of
    `defence_baselines.py`: record values from the logs, allowances from its state cache
    `data/state/<chain>.jsonl`, read only. For each filter, the rebuilt pairs kept by class and
    the summary of the arm's output must equal the E11 artefact of the same window (the artefact
    stores nothing finer). Any difference, a state point missing from the cache or a record
    without a value fails validation. A run of record without the baselines is refused before
    it starts.
  - An arm receives the records of the prescribed injection that its rule admits. The injector
    is assumed to make each record pass wherever its channel allows.
    - Channel S. As section 3.2 assumes, the registry token is one whose `transferFrom` emits an
      Approval of the remaining allowance; on a token that emits none there is no S record. The
      record is a zero-value Approval. The allowance of the owner for the placeholder is zero
      before and after its block, because the owner never approved that fresh account. `strict`
      drops the record (zero value), `no_zero_records` drops it, `state_change` drops it (no
      change), and `state_consistent` keeps it (the state equals the stated zero).
    - Channel T. The record comes from a token outside the registry whose code the injector
      writes, its `allowance` function included. The token is assumed to exist before the
      block of the record, so that `allowance` answers at the block before; a token created in
      the same block gives no answer there, and `state_change` would drop its record. `strict`
      drops the record (not a registry token). `no_zero_records` keeps it (the record states a
      positive value). `state_change` keeps it (the contract answers different allowances
      before and after the block). `state_consistent` keeps it (the contract answers the stated
      value).
    The rule of section 3.3 for the zero-value baseline is the same as before.
  - The injection is the one prescribed for the `raw` arm in section 3.4. No injection is
    searched for an arm, and an arm gets nothing in a case marked "not achievable".
  - For each arm, change, stratum and channel, the artefact gives the cases with an injection,
    the cases in which the arm admitted at least one record, the cases in which the kept pairs of
    the arm change, the cases in which the change of the case already holds in the arm without
    the injection, and the cases in which it appears (does not hold before the injection and
    holds after). The change is read on the target nodes of the raw case (for a merge, the
    members with the smallest ids of the two entities; for an attach, the outside address and
    the sampled member; for a removal, the pair). A filter can split a raw entity, so a merge of
    the parts of two entities that remain in an arm is not counted when those nodes are not in
    them. These are descriptions. No reading is fixed for them, and they do not enter G4 or C4.
  - The arms are evaluated with the local evaluator of section 3.4. In every tenth sampled case
    that has an injection, the arm's output is also compared with its heuristic output, and the
    arm with the admitted records is run with the full heuristic. Any disagreement fails
    validation.
  Reason: the baselines did not exist when the design was fixed. The admission rules follow from
  the definitions of the four filters and from section 3.2. They were written after the E11
  results (which filter keeps forged or unresolved pairs) had been read, and before any
  injection had been evaluated against a baseline. The pilot of 2026-11-19 ran on the corpus
  before this entry; it evaluated no baseline, and its counts are not results. A check on
  2026-12-03 rebuilt the four arms on Arbitrum One and compared them with the E11 artefact,
  without evaluating any injection: they were equal, every state point was in the cache and every
  record had a value. G4, C4, the sample, the seed and the checks of section 3.4
  are unchanged.
- 2026-12-03, after the runs of record of the injection and before any fee of Optimism was
  computed. Section 4 gives the fee of an OP Stack transaction as `gasUsed x effectiveGasPrice +
  l1Fee`. On Optimism, 18,002 of the 57,462 transactions behind forged records lie before the
  Bedrock upgrade (blocks 40,639,325 to 101,571,524). A receipt of that period has no
  `effectiveGasPrice` and no transaction type. One of the three endpoints returns no receipt of
  that period; the other two return it. The run of record stopped on the first such receipt, as
  the script required, and wrote no result. The rule is completed as follows.
  - A receipt without `effectiveGasPrice` is accepted only when it has `l1Fee` and no `type`,
    the chain is Optimism, and its block is below 105,235,063. That is the first Bedrock block:
    the endpoints answer it with a base fee and no transaction, and the receipts of the three
    blocks before it carry no `effectiveGasPrice`, checked on 2026-12-03. Any other receipt
    without the field still raises, or, if only one endpoint returned it, fails validation as
    unconfirmed.
  - For such a receipt, the gas price is the `gasPrice` of the transaction
    (`eth_getTransactionByHash`), asked from every endpoint. It is accepted only when two
    endpoints return the same value and none returns another; a difference raises. The fee is
    `gasUsed x gasPrice + l1Fee`, the rule of section 4 with the gas price taken from the
    transaction.
  - The artefact gives the number of transactions priced this way, per population and period.
    Validation also requires every such gas price to be confirmed.
  Reason: before Bedrock, Optimism (OVM 2.0) charged the L2 gas at the transaction's gas price
  plus the L1 data fee given in the receipt. A pilot check on 2026-12-03 (not of record) drew 12
  of the 18,002 transactions at random. For each, `gasUsed x gasPrice + l1Fee + value` equalled
  the sender's balance decrease across the block: 12 of 12 on one endpoint that serves the
  period, and 11 of 11 on the other, which left one balance unanswered. A pilot of the changed
  script on the same day (not of record, nothing cached) confirmed 16 receipts, 12 of them
  before Bedrock, and their 12 gas prices with two endpoints each. Bedrock receipts are read as
  before, so the 39,460 receipts already observed keep their values. The manifests of the
  injection runs of record name the earlier version of the fee script, which they hash but do
  not run. The populations, the checks of section 4, the
  periods and the prices are unchanged. The Arbitrum One fees are not affected.
- 2026-12-03, later the same day, during the fee run of record of Optimism and before any fee of
  Optimism was computed. Section 4 asks every receipt again from a second endpoint, and the
  entry above asks the gas price of a legacy transaction from every endpoint. The script asked
  every item from each of the three endpoints in turn. On that day one endpoint answered most
  batches with HTTP 429, a second refused most requests with an error of its per-second limit,
  and the third stopped answering (TLS handshake timeouts). The run of record was stopped, with
  its observation cache intact, because at these rates each pass over the 57,462 transactions
  would have taken about a day. The rule of asking is changed as follows.
  - An endpoint is not asked for an item (receipt, transaction or block) that two endpoints have
    already returned with one value. An item that two endpoints return with different values
    still stops the run, and an item that fewer than two endpoints return still fails
    validation. The legacy gas price is accepted when two endpoints return the same value.
  - A third endpoint that would have returned another value for an item already confirmed by
    two is not detected. This is the cost of the change.
  - Observations may be collected before the run by a separate tool that calls the script's own
    request and parsing functions, one connection per endpoint, and writes them to the same
    cache. The run of record reads them as its own and confirms every value itself.
  Reason: section 4 asks for two endpoints that agree, not three. The thresholds, the fee rule,
  the populations, the periods and the prices are unchanged. The Arbitrum One fees, computed
  under the earlier rule with two endpoints, are not affected.
