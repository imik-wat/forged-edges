# Breadth, by a third heuristic (E10) and a third chain (design)

Addendum of 2026-11-24 (end of section 10): the receipt guard of E10 on
Arbitrum One was raised to 5,100,000; no rule of the analysis changed.

Status: fixed on 2026-11-23, with decisions B1 to B5 as proposed in section 10: E10 on
Arbitrum and Optimism, and Base as the third chain, with HyperSync beside the public endpoint.
Drafted the same day. Nothing has been run. For the draft the only new data looked at were
endpoint answers: the number of Approval logs per block at ten points of the Base and zkSync Era
histories, and the limits of the public endpoints (section 9). No heuristic has produced any
output on data that is new to it. This version is committed and timestamped
(OpenTimestamps, `EXPERIMENT_BREADTH.md.ots`), and the anchor is awaited before the first run of a
heuristic on new data: the E10 pilot, or any run on Base. A pull of logs computes no outcome and
may start before the anchor. After the anchor only the operational parameters of sections 3.6 and
4.4 may change, and any change is recorded in the script header.

## 1. Question

The replication of the attribution on Optimism reads "replicated", by a narrow
margin on one share. The lower bound of the attribution differs in 3.38% of kept pairs, 2.97% of
addresses and 2.74% of entities on Arbitrum. On Optimism the figures are 0.66%, 0.74% and 1.04%.
Two weaknesses remain beside that margin. The effect was measured on the
smallest of Victor's three heuristics, and on two rollups of one type. This design has one branch for each.

- **Branch A, E10.** Victor's third heuristic, airdrop multi-participation, on the two chains of
  record. It asks which property of a heuristic decides whether forged records reach its output
  (RQ2). With it the paper covers the whole published family: deposit reuse (E3),
  self-authorization (E4) and airdrop multi-participation (E10).
- **Branch B, a third chain** for the self-authorization experiments. Base would test whether the
  effect replicates where poisoning is heavier. zkSync Era would show what happens where poisoning
  is almost absent.

Either branch can be dropped without changing the rest.

## 2. What is already known

| | Arbitrum | Optimism | Base | zkSync Era |
|---|---|---|---|---|
| Rollup type | optimistic | optimistic (OP Stack) | optimistic (OP Stack) | ZK |
| ERC-20 Transfer rows on disk, whole history | 3,120,373,382 | 2,528,844,374 | 9,468,735,901 | 2,175,681,014 |
| Approval rows on disk | 688,224,664 | 754,315,569 | none | none |
| Poisoning candidates of the detection pipeline | 28,963,494 | 4,674,641 | 53,485,610 | 97 |
| E3 deposit reuse, raw against moderate, within the method's cutoff | barely | barely | not run | not run |
| E4 lower bound | moves | moves, on the entity share only | not run | not run |
| E1 exposure of the counterparty graph | large | not run | not run | intermediate |

Sources: `results/<chain>_detection.json` at the repository root (rows and poisoning candidates),
`results/self_authorization_*_w0-*.json` (`scan.rows`), `results/deposit_reuse_*.json`
(`windows.seconds.raw_vs_moderate.within_cutoff.reading_post_hoc`),
`results/approval_attribution_*_w0-*.json`, `results/edge_provenance_*.json`.

The two runs of the attribution differ the way the poisoning counts do. Optimism has about a sixth
of Arbitrum's poisoning candidates. Its effect is a fifth to two fifths as large, depending on the
share. That is an observation on two chains, not a test. Branch B makes it a prediction that can
fail.

## 3. Branch A: E10, airdrop multi-participation

### 3.1 The heuristic as published

F. Victor, "Address Clustering Heuristics for Ethereum", FC 2020, Section 5.2 (text in
`forged_edges_runs/reading/victor_fc2020/paper.txt`).

1. **Airdrops.** A distribution is a set of Transfers of one token, from one source, all with
   one fixed amount. A distribution is an airdrop if it has at least 1,000 recipients and the
   median block difference between its consecutive transfers is below 2. In the paper's words, at
   least 500 recipients received their tokens "in consecutive time steps of at most one block,
   corresponding to about 15 seconds on average".
2. **Aggregation.** Recipients of an airdrop that "forward the exact received amount to a single
   address" are clustered with that address. The second hop must not be an exchange, a smart
   contract (a DEX, for example) or an inactive account. Two recipients suffice (`agg_min = 2`).
3. **Entities.** Clusters are joined across airdrops. Entities of more than 1,000 addresses are
   set aside as implausible.

The paper states no value filter and no token filter.

### 3.2 Declared deviations

- **X1. Transfers only.** ERC-20-shaped Transfer rows, as in E3. Mints appear as transfers from
  the zero address. The paper also reads `Mint`, `Distr`, `Airdrop` and `Tokendrop` events, which
  the corpus does not hold. Airdrops of the native currency are not seen.
- **X2. Time.** Arbitrum blocks are about 0.25 s apart and Optimism blocks 2 s. The primary
  variant therefore uses the paper's own translation: the median gap between consecutive transfers
  of the distribution is at most 15 s by block timestamp. Transfers are ordered by block and log
  index. The literal rule (a median below 2 blocks) runs beside it as a description, as in E3.
- **X3. Exchange labels.** The Dune list, pinned by commit, as in E3 and E4. No second label set.
- **X4. Account kinds.** From `account_status.py`: no code, and nonce above zero for "active".
  This is the node's state on the day of the lookup.
- **X5. Amounts.** The 256-bit amount must match exactly. Zero is a fixed amount, so the raw
  record set keeps zero-amount distributions.
- **X6. Forwards.** A forward is a Transfer of the airdrop's token and amount from the recipient
  to the second hop. It must come at or after the block in which that recipient first received
  the airdrop. There is no upper time limit, since the paper states none (its median was ten days).
- **X7. Where the conditions apply.** The paper's text puts the exchange, contract and inactivity
  conditions on the second hop (the collector), and that is what is implemented. The caption of
  its Figure 4 can also be read as putting them on the first-hop recipients. That reading is not
  implemented, but it is described (section 3.5).
- **X8. No separate cap on aggregations.** An aggregation of 1,000 or more recipients forms an
  entity of more than 1,000 addresses, which step 3 sets aside anyway.

### 3.3 Arms

**Record sets, as in E3.** The heuristic is run from step 1 on three sets:
- `raw`: every row;
- `moderate`: value above zero, emitter not a known impersonator (exact or decorated);
- `strict`: registry tokens, value above zero.

**Attribution, as in E4.** On the candidate links of `raw`:
- `raw`;
- `no_forged`: without the forged links;
- `owner_caused`: owner-caused links only.

After a class is removed, `agg_min`, the joining and the entity cutoff are applied again. An
aggregation left with one recipient therefore disappears.

### 3.4 Evidence per forwarding record

A link is a pair (recipient r, collector c) that a qualifying aggregation creates. Its evidence is
the set of forwarding records Transfer(r → c, amount a) of token T. The distribution records from
the source to r are not r's act and are not classified. The kinds follow `approval_attribution.py`,
adapted to Transfer records. R3 is added because E8 counts it as owner-caused in its primary arms
(A1 of that design).

| Kind | Rule | Counts as |
|---|---|---|
| `registry_positive` | T is a registry token and a > 0. The token moved r's balance, which needs r's call, r's permit or an allowance r gave. No lookup is needed. | owner caused |
| `owner_sent` | The transaction was sent by r. | owner caused |
| `owner_code` | The transaction was sent to r and not by r: r's delegated code ran (E8's R3). | owner caused |
| `stranger_zero_transfer` | Registry token and a = 0. The transaction was neither sent by r nor sent to r, and it moves no positive amount of T out of r. | not owner caused |
| `emitter_controlled` | Any other token, neither sent by r nor sent to r. | no evidence |
| `unexplained` | Registry token and a = 0, matching neither pattern above. | no evidence |
| `no_receipt` | The receipt is missing, or it does not contain the record. | no evidence |

Each link gets the first class that applies, over all of its forwarding records in qualifying
aggregations:
- `owner_caused`: at least one owner-caused record;
- `incomplete`: at least one record without a receipt;
- `forged`: every record is a `stranger_zero_transfer`;
- `unresolved`: anything else.

### 3.5 Readings (fixed with this file)

**Comparison rule.** `compare` of `self_authorization.py`: the shares of kept links, clustered
addresses and entities that differ between two arms.
- moves: at least 0.01 on any of the three;
- barely: all three below 0.001;
- small: otherwise.

The rule is computed on the output the method keeps (entities of at most 1,000 addresses), which
is the lesson of E3. The whole output, including the entities set aside, is reported without a
reading.

- **E10-L (primary, the form of E4).** Two comparisons, each read by the rule above:
  - lower bound: `raw` against `no_forged`;
  - upper bound: `raw` against `owner_caused`.

  The verdict is that of `approval_attribution.py`: "moves" if the lower bound moves; "not
  attributed" if only the upper bound moves; otherwise the upper bound's reading.
- **E10-F (the form of E3).** `raw` against `moderate`. `moderate` against `strict` is reported
  as the price of the sound filter and is never read as pollution.
- **E10-R, the RQ2 statement.** In the paper's comparison of the three heuristics, each chain
  shows three readings, as they come out:
  - E3's within-cutoff reading;
  - E4's verdict;
  - E10-L's verdict.

  There is no test and no ranking.

Also reported, without a reading:
- airdrops by token class (registry, exact impersonator, decorated impersonator, other) and by
  amount (zero or positive);
- the number of aggregations;
- candidate links by class.

For the links in the raw output, also:
- class and token class;
- the links whose recipient is not an active EOA, which is what the other reading of X7 would
  remove;
- the entities that rest only on links of tokens outside the registry;
- for forged links, the number of distinct transaction senders and how concentrated they are;
- the literal-block variant of X2.

No reading is tested. Like those of E8 and E11, the readings are descriptive.

### 3.6 Data and lookups

- **Data.** The Transfer corpus on disk (`data/raw/hypersync/<chain>/`, block timestamps in
  `blocks.parquet`). No pull is needed.
- **Scan.** Two passes, built like the scan of E3:
  1. Rows are partitioned by a 64-bit hash of (source, token, amount) into scratch files under
     `forged_edges_runs/`. The exact airdrop set is then computed per partition on the full key, so
     a hash collision can only let an extra row through.
  2. Forwards are matched on (recipient, token, amount) against the airdrop recipients.

  Scratch needs at most about 40 bytes per row: 125 GB for Arbitrum, against 555 GiB free on
  23 November. Free space is checked before the start.
- **Lookups.**
  - Account kinds of the candidate collectors, through `account_status.py` with its cache and
    endpoint tables.
  - Receipts for the forwarding records without a `registry_positive` record, through the
    endpoints of `approval_attribution.py` and its cache. An audit sample of 200 is asked again
    from another endpoint.
- **Cost guard.** The pilot reports how many receipts the run of record would need. If that is
  more than 2,000,000 on Arbitrum or 300,000 on Optimism, the run stops before its lookups and goes
  on only if the guard is raised. The figures come from the receipt rates measured for E4: more than 180 a second
  on Arbitrum, about 20 a second on Optimism.
- **Operational parameters that may change after the pilot.** Workers (at most 4), number of
  partitions, batch sizes, paces, passes and the size of the audit sample.

### 3.7 Checks, tests, re-derivation

**Validation:**
- rows with non-empty data in each pass equal `total_erc20_transfers` of the detection artefact;
- every airdrop is recounted on its full key;
- the record sets are nested, and so are the arms;
- the classes add up;
- every receipt carries the hash asked for and contains the record (log index, token, from, to,
  value);
- the audit sample agrees.

**Tests (no network)**, against a brute-force reference on small synthetic corpora:
- each step of section 3.1 and each deviation (X2 both variants, X5 zero amounts, X6 order, X7,
  X8);
- each evidence kind and each link class;
- the re-application of `agg_min` and of the cutoff after a removal.

**Re-derivation.** `verification/rederive_airdrop.py` imports nothing from `scripts/`.
- Part 1 recomputes the airdrop set from the raw parquet, with a sort-based method and its own
  encoding. It then recomputes the candidate links, the classes from the cached receipts with its
  own decoding, the arms and the comparisons.
- Part 2 fetches again the receipts behind the links in the raw output that are owner-sent,
  owner-code or forged. It asks each provider other than the one that served the cache, in turn
  (the lesson of E8), and fails if any receipt is not served.

### 3.8 What E10 cannot show

- That a link is a false link. There is no ground truth of common control.
- That an `emitter_controlled` record is forged. The upper bound is a bound.
- That every airdrop found is a real airdrop. The paper names this as its main weakness. The
  token-class breakdown says what the found airdrops are.
- Forwards of the native currency, and the minting events the paper also read.
- Novelty, which is not settled: the airdrop literature has not been searched for this branch.

### 3.9 Cost

About four days in all:
- 1.5 to 2 days of building (the scan, the attribution through the existing receipt code, tests,
  re-derivation);
- a pilot on the newest tenth of the Arbitrum history;
- the two runs of record, a few hours each plus lookups;
- the re-derivation.

## 4. Branch B: a third chain

### 4.1 Candidates

| | Base | zkSync Era |
|---|---|---|
| Type | optimistic, OP Stack (like Optimism) | ZK (a second family) |
| Poisoning candidates (section 2) | 53,485,610, the most of the four | 97 |
| What the result would test | whether the effect holds where poisoning is heaviest | the boundary: no effect is expected |
| Approval logs per block, ten points of the history | 1.2 to 41 on the eight points answered; the two others exceeded 50 | 0.13 to 4.8 on eight points; the two others exceeded 5 |
| Approval rows, estimate | at least 1.3 billion (the mean of the answered points), likely up to about 2 billion | 120 to 200 million |
| Public endpoint for logs | only `base.gateway.tenderly.co`: at most 1,000 blocks and 20,000 logs per query, about 2,700 logs a second sustained | `mainnet.era.zksync.io`: at most 10,000 logs per query, ranges of 10,000 blocks accepted |
| Pull, one connection | 6 to 9 days; 3 to 5 with HyperSync beside it (decision B3) | under a day (estimate; adaptive ranges not yet tried) |
| Memory | dense chunks like the densest of Optimism: 2 workers and the watchdog | small |
| Whole branch | 1.5 to 2 weeks of mostly unattended machine time | 2 to 4 days |

### 4.2 What is run

- **Run:** E4 (`self_authorization.py --of-record`, `approval_attribution.py --of-record`), E5
  (`forged_senders.py`) and E9 (`limit_sensitivity.py`), with their re-derivations
  (`rederive_attribution.py`, `rederive_limits.py`).
- **Not repeated:** E3, E8 and E11. The paper says so. E3 could run from the Transfer corpus on
  disk, but Base holds three times Arbitrum's rows. E8 and E11 need archive state, transaction
  bodies and traces from endpoints that are not measured for these chains.
- **Configured first, as for Optimism on 18 November:**
  - endpoint tables for account kinds, receipts and the spot check, measured and recorded in the
    README;
  - the token registry (`analysis/config/tokens.json`: six tokens for Base, seven for zkSync Era)
    and the impersonator file (`results/<chain>_fake_tokens.csv`, present for both chains);
  - one chunk pulled from two sources and compared row by row.
- **zkSync Era only.** Every account there can carry its own code (native account abstraction),
  so the meaning of an empty `eth_getCode` and of the nonce is checked before `account_status.py`
  is trusted on that chain. Use at most 4 workers there, by the rule of the repository.

### 4.3 Reading, fixed in advance

The replication rule applied to Optimism, unchanged: "replicated" if the lower bound of
`approval_attribution.py` reads "moves", "not replicated" otherwise. The result is reported
whatever it reads.

The expectation is stated now and is not a test: if the effect follows poisoning, Base reads
"replicated" and zkSync Era "not replicated". If Base reads "not replicated", the paper says that
the effect replicated on one of two further chains. It does not explain the result away.

### 4.4 Risks and operational parameters

- **Endpoint limits.** Tenderly's gateway serves Base without a key under limits that it can
  change. The pull is resumable by chunk. Every chunk is audited on short ranges against a second
  provider, which is still to be found for Base: `mainnet.base.org` answered HTTP 429 at once, and
  publicnode refuses log queries without an address.
- **Memory.** Base reaches 40 or more Approval logs per block. A chunk of a million blocks there
  holds about as many rows as the densest Optimism chunks (up to 56 million, which took 35 to
  45 GB per worker), or more. If a chunk is still too large, its size is halved for Base.
- **Operational parameters that may change:** chunk size, query ranges, paces, workers, the
  audit's ranges and endpoints.

## 5. Recommendation

**Both branches: E10 on the two chains of record, and Base as the third chain.**

- **Why both.** The two branches answer different objections. A shows whether the result depends
  on which heuristic is tested. B shows whether it depends on which chain is measured.
- **Why they can run side by side.** The Base pull is network-bound and uses an endpoint that E10
  does not touch. E10 is bound by the disk and the CPU, and makes its lookups on Arbitrum and
  Optimism endpoints.
- **Why Base over zkSync Era.** The question raised by the narrow margin on Optimism is whether
  the effect generalises where poisoning is active. zkSync Era has 97 poisoning candidates, so its
  result is predictable. It would bound the claim rather than test it. If the
  second family is wanted as well, zkSync Era adds 2 to 4 days and can follow Base.

## 6. Order

1. Decisions B1 to B5; then commit and timestamp.
2. Branch B: configure the Base pull (and HyperSync, if B3 allows it), measure the second
   provider, and start the pull.
3. Wait for the anchor.
4. E10: script, tests and re-derivation, written before the pilot.
5. E10 pilot (not a result). Then the runs of record on Arbitrum and on Optimism. Then the
   re-derivation.
6. Branch B, when the pull ends: endpoint tables, lookups, runs of record, re-derivations.
7. README.

## 7. Effect on the schedule

Expected ends of the two branches:
- E10: about 27 November;
- Base: between 4 and 10 December if started on 24 November;
- zkSync Era, if added: 2 to 4 days more.

## 8. What this design cannot show

- Ethereum itself, or rollups outside the two families.
- A claim about heuristics other than Victor's three.
- Anything about deliberate use against forensics; the injection experiment is E7.
- With three or four chains, a relation between poisoning and effect size can be described but
  not tested.

## 9. Probes made for this draft (2026-11-23, read-only, User-Agent "research-client")

The probe scripts were not kept.

- **Base, `base.gateway.tenderly.co`.**
  - Head 61,384,390.
  - Approval logs per block at ten evenly spaced points (400-block ranges): 21.8, 1.2, 15.4,
    23.2, 32.1, 31.0, over 50, 40.8, over 50, 4.0.
  - Ten consecutive 400-block queries from block 38,058,321: 113,433 logs in 42.7 s, with four
    queries over the 20,000-log limit.
- **Base, other endpoints.** `mainnet.base.org` answered HTTP 429 to every query.
  `base-rpc.publicnode.com` asks for an address, or answers HTTP 403.
- **zkSync Era, `mainnet.era.zksync.io`.**
  - Head 73,080,216.
  - Logs per block at ten points (2,000-block ranges): 1.79, 4.80, 3.14, over 5, over 5, 1.06,
    1.25, 0.31, 0.13, 0.30.
  - 6,541 logs in 9.7 s on fixed ranges at a sparse point, so the rate was bound by the number of
    requests.
  - `zksync.drpc.org` answered HTTP 400 to every log query.

## 10. Decisions (2026-11-23: yes to B1, B2, B3, B4 and B5 as proposed)

- **B1. Branch A (E10) on Arbitrum and Optimism?** *Proposed: yes*, with deviations X1 to X8 and
  the readings of section 3.5.
- **B2. Third chain?** *Proposed: Base.* Alternatives: zkSync Era, both (Base first), or none.
- **B3. HyperSync beside the public endpoint for the Base pull?** The earlier use of
  HyperSync ended on 19 November, so its use must be allowed again, and the token must
  still work. *Proposed: yes, if allowed*; without it, tenderly alone (6 to 9 days).
- **B4. Experiments repeated on the third chain?** *Proposed:* E4, E5 and E9 with their
  re-derivations. E3, E8 and E11 are not repeated, and the paper says so.
- **B5. Cost guard of E10?** *Proposed:* stop before the lookups and ask if the run of record
  needs more than 2,000,000 receipts on Arbitrum or 300,000 on Optimism.

### Addendum of 2026-11-24: B5 revised

- The first run of record on Arbitrum One stopped at the guard. The attribution needs the
  receipts of 5,048,565 transactions; the scan had validated. The artefact is kept as
  `results/airdrop_arbitrum-one_w0-491701806_VALIDATION_FAILED_v1.json`.
- The guard of Arbitrum One was raised to 5,100,000, at an estimated 8 to 10 hours on the
  public endpoints and about 2.4 GB of cache. The guard of Optimism stays at 300,000; if Optimism
  needs more, its run stops again before its lookups.
- The run passes the value with `--receipt-guard` and records it in its manifest beside the value
  of B5.
- The guard decides only whether a run goes on. No rule of the analysis changed, so the run does
  not wait for a timestamp of this version. The proof of the first version is kept as
  `EXPERIMENT_BREADTH.md.v1.ots`.

### Addendum of 2026-11-25: Optimism guard, receipt prefetch and a check of the scratch files

- The run of record on Optimism stopped at the guard of B5: the attribution needs the receipts
  of 4,501,897 transactions (`results/airdrop_optimism_w0-155265270_VALIDATION_FAILED.json`).
  The guard of Optimism was raised to 4,600,000, and the receipts are fetched beforehand
  from three public endpoints at once (`scripts/prefetch_airdrop_receipts.py`). The prefetch
  sends the same requests, in the same batches and passes and with the same reduction, as the
  run, and records the endpoint of every answer. The run reads the cache and asks only for what
  is missing.
- Three later scans of Optimism with the same code gave three different counts of recipient
  entries or forward records. A check that recorded a digest of every block written to the
  scratch files found the cause on the external drive: one 512 KiB allocation cluster of a newly
  written scratch file read back different from what was written (partly zeros, partly other
  data), with the right file size and no error from the system. The drive was not repaired. The
  files written since the restart of 19 November that later steps read showed no damage (the
  Base approval chunks decoded in full, the receipt and account caches parsed, `git fsck`).
- From version 3 of the script, E10 writes and reads its scratch files through guarded copies of
  the partition writer and reader (`scripts/scratch_guard.py`). Every block written carries its
  SHA-256 in a `.dig` file beside it, and every block is checked when it is read back. A file
  without a digest or any difference stops the run, which is then run again. The copies write
  the same bytes in the same layout as `dust_sweep.py`, which stays unchanged so that the hashes
  recorded in its artefacts stay valid. The scans of record still to run on Base get the same
  guard before they run.
- The run of record on Arbitrum One (version 2) used the code without the guard. Its result
  equals the stopped first run on every field that run wrote, and its two full scans agree at
  every pass.
- The manifest of E10 now also records the SHA-256 of every module of the repository that the run
  loaded, at the start and at the end of the run, and lists the modules that changed in between.
- No rule of the analysis changed. The run of record on Optimism starts after the prefetch and
  after the timestamp of this version is complete. The proof of the version of 24 November is
  kept as `EXPERIMENT_BREADTH.md.v2.ots`.

### Addendum of 2026-12-01: the run of record on Optimism and part 2 of the re-derivation

- The run of record on Optimism ran on 30 November 2026 from 16:52 to 19:56 UTC with version 3 of
  the script and wrote `results/airdrop_optimism_w0-155265270.json`: validation passed, the receipt
  audit found 0 of 200 contradicted, and no loaded module changed during the run. Of its 4,502,701
  receipts, 10 were not in the prefetch cache and were fetched by the run.
- Four earlier attempts on 30 November wrote no result. The first ended with the shell
  that had started it. The scratch guard stopped the next three in pass 1, each at one
  whole 512 KiB cluster of a newly written scratch file that read back different from the digest
  written with it, in three different files. Two of the damaged files are kept outside the tree
  for inspection. The drive was then connected directly, and a write test shaped like pass 1
  (two writers, 512 files, appends of 20 to 200 KB, no page cache on write or read) wrote and read
  back 120 GB without a difference before the run of record started.
- Part 2 of the re-derivation (section 3.7) ran on a sample on both chains, a change of
  25 November made after the population on Arbitrum One proved larger than public endpoints could
  serve in the time available: every transaction behind a forged link of the raw output, plus a
  uniform sample without replacement of 3,000 of the other transactions, with seed 20261125
  (`verification/rederive_airdrop.py --part2-sample 3000`). On Optimism this took 56 forged-link
  transactions and 3,000 of 160,754 others. Part 1 agreed on 135 of 135 counts; in part 2 every
  transaction was served by another provider and every record was confirmed.
- No rule of the analysis changed. The proof of the version of 25 November is kept as
  `EXPERIMENT_BREADTH.md.v3.ots`, and this version is timestamped.
