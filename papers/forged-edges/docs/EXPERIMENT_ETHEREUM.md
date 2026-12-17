# E18: self-authorization on Ethereum mainnet (design)

Addendum 1 of 2026-12-10 (section 10): what the implementation fixed after this design was fixed (end block,
endpoints, the impersonator declaration, the second pass, the script of E13); no rule, reading or
threshold changed.

Status: fixed on 10 Dec 2026, with the choices E1 to E5 of section 9.
Nothing has been run. For this design the only new data looked at were file listings and Parquet
footers of the public dataset (section 8): byte sizes and row counts of four days of logs and
transactions, and the schemas. No Approval log of Ethereum has been read and no heuristic has
produced any output on Ethereum. This file is committed and timestamped (OpenTimestamps), and the
anchor is awaited before the first run of a heuristic on Ethereum data. A pull computes no outcome
and may start before the anchor. After the anchor only the operational parameters of section 7 may
change, and every change is recorded in a dated addendum.

## 1. Question

Does the problem matter where the heuristic is used? Victor proposed self-authorization for Ethereum. Darlin et al. (2022) ran it on
a set of DeFi users; Thuerkauf (2023) ran a variant that reads approval calls the address itself sent, on
Ethereum and Polygon PoS, which another account cannot cause. The paper measures three rollups
only and says that it makes no claim about Ethereum.

E18 asks the question of E4 on Ethereum mainnet: how many candidate pairs of the published heuristic
rest only on a stranger's zero-value records, how many reach its output, and whether removing them
changes the output by the rule of Section III-E of the manuscript. It also asks the descriptive
questions of E5 (who sends the forged records), E9 (dependence on the degree limit) and E13 (a
matched removal of as many other pairs).

## 2. What is known before the run

- Ethereum carries far more history than the three rollups: in the public dataset a day of late
  2026 holds about 5.6 million logs and 1.9 million transactions (section 8).
- Whether a token writes an Approval record when `transferFrom` spends an allowance depends on its
  code. Several of the oldest and largest Ethereum tokens were written before that behaviour was
  common. This is stated as an expectation, not a test: forged pairs may be rarer on Ethereum than
  on the rollups, and the reading may then not recur. The result is reported whatever it reads.

## 3. What is run

- **E4 on Ethereum**: `self_authorization.py` and `approval_attribution.py`, unchanged in their
  rules, with the arms raw, no-forged and owner-caused, the three shares and the verdict.
- **E5**: `forged_senders.py` (poisoning, related, other).
- **E9**: `limit_sensitivity.py` at limits of 5, 10, 20 and 50.
- **E13**: `reference_groups.py`, 1,000 draws with the seed and the classes of degree of E13.
- **E14 pairwise measures**: the adjusted Rand index and pairwise precision and recall of raw
  against no-forged, as in Table XIV.
- **Re-derivations**: `verification/rederive_attribution.py` and `verification/rederive_limits.py`
  on Ethereum.
- **Not run** (decision E2): E15 (two-sided heuristic), the resolution by permits and delegated
  code (E8, not run on Base either), deposit address reuse and airdrop multi-participation, the
  exposure of the counterparty graph, E16 and E17.

## 4. Data

### 4.1 Window

From the genesis block to the last block of 30 November 2026 (UTC), the last complete month
before this design (decision E3). The block number is fixed from the dataset's block table before
the pull and recorded here in an addendum.

### 4.2 Source

The AWS public blockchain dataset, `s3://aws-public-blockchain/v1.0/eth/`, tables `logs` and
`transactions`, one Parquet file per day, read anonymously (decision E4). It is the only free
source that holds the whole history at the needed speed; public JSON-RPC endpoints are kept for
audits and for account kinds.

- **Approval logs.** Every log of the window whose first topic is the Approval signature is written
  into chunks of block ranges in the format of the rollup pulls (`logs.parquet` with log index,
  transaction hash, block number, emitter, data and three topics; `blocks.parquet`; `_SOURCE.json`;
  `_DONE`). `self_authorization.py` then reads them as it read the rollup chunks. Each chunk records
  its source, the days read and the script hash.
- **Audit of the pull.** The spot check of `self_authorization.py` counts the Approval logs of
  random block ranges on a public endpoint and compares them with the disk. In addition, for a
  fixed random sample of days, every Approval log of a sample of blocks is compared field by field
  with `eth_getLogs` of a public endpoint. A difference stops the run.
- **Receipts.** `approval_attribution.py` needs the receipt of each transaction of the pairs without
  a registry-positive record. They are built from the same dataset (the logs of the transaction and
  its sender, target, status and type) in the JSON form of `eth_getTransactionReceipt`, and written
  to the receipt cache. The script's own audit then asks a random sample again from a public
  endpoint and stops on any difference, so every receipt source is checked against a second
  provider.
- **Transfers for E5.** `forged_senders.py` reads the Transfer logs of registry tokens. They are
  taken from the same dataset in a second pass, restricted to rows whose sender or recipient is an
  account of a candidate pair (the only rows the script uses), and written in the format of the
  rollup Transfer corpus.

### 4.3 Account kinds

`account_status.py` with a table of public Ethereum endpoints measured as for Base (code probe,
nonce batches, a second endpoint for every empty answer). The kind is the node state on the day of
the lookup, as on the rollups.

### 4.4 Registry, exchanges, impersonators

- **Registry** (decision E5): the nine Ethereum tokens chosen by the procedure and the target
  symbols of the rollup registries (reverse lookup at CoinGecko, verified 5 August 2026), built for
  another study of this group on its own Ethereum sample: WETH, USDT, USDC, WBTC, DAI, LINK, UNI,
  AAVE and USDe. It is fixed before any Approval log of Ethereum is read and is copied into this
  tree with its provenance.
- **Exchanges**: the pinned list of the paper (`cex_evms_addresses.sql`, one list for all EVM
  chains).
- **Impersonators**: not built for Ethereum. Classes C and D then fall into O and OZ. This changes
  no evidence kind of the attribution (a record of a token outside the registry not sent by the
  owner is emitter controlled in either case), so the arms, the forged pairs and the verdict are
  unaffected; the class counts of `self_authorization.py` that separate C and D are reported as not
  available. `self_authorization.py` gets an explicit option for this, recorded in its artefact; a
  missing file still raises.

## 5. Reading, fixed in advance

The rule of Optimism and Base, unchanged: the reading recurs on Ethereum if the no-forged comparison
reads moves. The thresholds, shares and verdict are those of Section III-E. E5, E9, E13 and the
pairwise measures are descriptions, as on the rollups, with the readings of E9 and the p-values of
E13 computed by the same code. The result is reported whatever it reads, in the main text and in
Table III.

## 6. Checks and tests

- Unit tests for the AWS reader (chunking by block, the Approval filter, the receipt builder, the
  Transfer filter) on synthetic days, written before the first pull, and an integration test
  that runs the unchanged scripts on a synthetic Ethereum chunk.
- The audits of section 4.2. A chunk whose blocks are not contiguous, or a day file missing from
  the listing, stops the pull.
- The re-derivations of section 3, which read the Approval chunks and receipts independently.

## 7. Operational parameters (may change after the anchor, with an addendum)

Chunk size in blocks, number of parallel reads from the dataset, request timeouts and retries, the
endpoint table and its weights, workers and memory guards of the scripts (heavy jobs one at a time
on the shared machine), the sample sizes of the audits.

## 8. Probes made for this draft (10 Dec 2026, file listings and footers only)

| Table, day | Bytes | Rows |
|---|---|---|
| logs, 2017-06-01 | 12.4 MB | 76,625 |
| logs, 2021-06-01 | 371.3 MB | 2,140,495 |
| logs, 2024-06-01 | 563.0 MB | 3,261,157 |
| logs, 2026-11-30 | 1,074.2 MB | 5,648,652 |
| transactions, 2026-11-30 | 911.3 MB | 1,922,497 |

The whole logs table of the window is therefore of the order of one to two terabytes to read, once
for the Approval pass and once for the Transfer pass. The drive has about 400 GB free. Only the
filtered rows are stored (Base, the largest rollup, needed 111 GB for its Approval chunks).

## 9. Choices (10 Dec 2026)

- **E1.** Run E18 as above. Estimated cost: one to two days of machine time.
- **E2.** Scope: E4, E5, E9, E13 and the pairwise measures only (section 3). The two-sided
  heuristic on Ethereum would add a pass over the transactions with their input; it is not run.
- **E3.** Window: genesis to the last block of 30 November 2026 (UTC).
- **E4.** Source: the AWS public dataset, audited against public endpoints.
- **E5.** Registry: the nine-token Ethereum registry of the group's earlier study, unchanged,
  because it was fixed before any of these data were read.

## 10. Addendum 1 (10 Dec 2026): what the implementation fixed after the design

Recorded after the anchor of the version of 10 Dec 2026 (SHA-256
`306b9570...`; proof `EXPERIMENT_ETHEREUM.md.v1.ots`, Bitcoin block 979,531, mined 10:33:52 UTC on
10 December 2026). Section 7 allows these changes; none touches a rule, a reading or a threshold.

- **What was read before the anchor.** The Approval pull started at 09:39 UTC on 10 December
  (section 4.2 allows it) and checks every log it keeps (counts and fields, nothing derived from
  pairs). The endpoint probes of that morning sent the owners of the Approval logs of two trial
  days (1 June 2017 and 30 November 2026) to public endpoints as addresses to look up, and compared
  the endpoints' receipts and logs with each other and with the trial days. No pair was formed and
  no heuristic or classification of this tree ran on Ethereum data before the anchor.
- **Window (4.1).** The blocks partition of 30 November 2026 holds blocks 26,524,359 to
  26,531,541 and that of 1 December starts at 26,531,542, so the window is blocks 0 to 26,531,541,
  written `w0-26531542` by the scripts. The genesis block is in no partition; it has no
  transaction and so no log.
- **Approval pass (4.2).** Chunks of 500,000 blocks, the grid of the Base pull. Six days are read
  at a time; the S3 client waits 30 s to connect and 180 s for a request and retries up to ten
  times. Each day is checked as `scripts/fetch_approvals_aws.py` states (consecutive and
  hash-linked headers, timestamps inside the day, every Approval log in a block of the day with
  that block's hash and timestamp, emitter and topics set in the block's log bloom).
- **Audit of the Approval pass.** Seed 18, 40 days, three ranges of 20 blocks per day, at least
  100 ranges checked, every field compared; also every block before the first logs partition
  (5,000 blocks per request), where no Approval log may be. Endpoints, in order:
  mainnet.gateway.tenderly.co, rpc.mevblocker.io; the Transfer audit of the second pass uses the
  same two.
- **Spot check of `self_authorization.py`.** rpc.mevblocker.io, mainnet.gateway.tenderly.co,
  rpc.flashbots.net, in this order. flashbots is last because one of its answers for block
  3,800,850 was the error "pruned history unavailable" and the next answer for the same range was
  complete; an error moves the check to the next endpoint and is never counted as zero.
- **Impersonators (4.4).** The "explicit option" is a declaration per chain in
  `scripts/edge_provenance.py` (`NO_IMPERSONATOR_LIST`), read by every script that loads the token
  sets, so the scripts cannot disagree; `self_authorization.py` records it in its artefact
  (`token_sets`). A file of impersonators for a declared chain raises, and every other chain still
  needs its file.
- **Registry (4.4).** `config/tokens_eth.json`, byte-identical to the file of the earlier study
  (git blob `88e3a7e`), with its provenance in `config/tokens_eth.SOURCE.json`; the shared
  `analysis/config/tokens.json` is not edited.
- **Receipts (4.2).** Built by `scripts/fetch_lookups_aws.py` from the logs and transactions
  tables in the node form and reduced by `approval_attribution.reduce_receipt`; the cache holds
  the reduced form (sender, Transfer and Approval logs of the ERC-20 form), as it does for a receipt
  from an endpoint. The transactions are those of a plan that `approval_attribution.py
  --plan-out` writes without asking any endpoint.
- **Transfers for E5 (4.2).** The second pass keeps the registry Transfer logs whose sender is an
  owner or a spender of a candidate pair without a registry-positive record, or whose recipient is
  such an owner (from the same plan): a subset of the accounts of candidate pairs that still holds
  every row `forged_senders.py` selects. Its count of rows read is a count of this corpus, not of
  all Transfer logs. The pass is audited like the Approval pass (seed 19, 40 days, two ranges
  beginning at a kept row and one at random per day, 20 blocks, at least 100 ranges and 50 rows).
- **Tests (6).** The tests of the Approval reader were written before the pull; those of the
  receipt builder and the Transfer filter were written after the Approval pull had started and
  before the second pass.
- **E13 (3).** The run of record is made by `scripts/reference_checks.py`, the script that made
  E13 on the rollups; `reference_groups.py`, named in section 3, is its post hoc description by
  token and is not run. The p-values of E13 on Ethereum are reported without the Holm adjustment
  of the rollup family, which was fixed before E18 and is left unchanged.
- **Pairwise measures (3).** `scripts/review_checks.py eth` computes the agreement block only.
- **Account kinds and receipt audit (4.3).** Measured on 10 Dec 2026:
  code and nonces from ethereum-rpc.publicnode.com
  (weight 6), rpc.mevblocker.io (4) and api.zan.top (3, not sent the probe); the probe also on
  mainnet.gateway.tenderly.co. The attribution audits its receipts on mevblocker, publicnode and
  api.zan.top; the raw-receipt check of the re-derivation asks api.zan.top and publicnode.
  blastapi is left out: it was throttled, and for transactions before the Byzantium fork it gives
  a status the other endpoints do not give.
