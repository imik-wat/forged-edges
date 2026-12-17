# E15: a heuristic with evidence from both accounts (design)

Status: fixed on 2026-12-05. Nothing below has been run, and no
quantity named here has been computed. No transaction of the pull described in section 2 has been
fetched. The part is added after the results of every other part were known and is reported as
such. This version is committed and timestamped (OpenTimestamps, `EXPERIMENT_TWO_SIDED.md.ots`),
and the anchor is awaited before the pull starts. After that, only operational parameters may
change, recorded in the script header and in section 11.

## 1. Questions

The restricted heuristic of the manuscript admits pairs whose owner the injector controls
(channel O): an injector names a victim as the spender of its own accounts, and the victim does
nothing. The two-sided heuristic asks, for every pair, also for an act of the spender: a
transaction that the spender sent to a registry token and that moved tokens out of the owner with
`transferFrom`. Under the stated assumption (A3) such a transaction needs an allowance that the
owner gave, so it shows that the owner named the spender, and its input, signed by the spender,
names the owner.

1. How many candidate pairs have a drawing transaction (section 3), per chain, and how many of
   them are kept in the output of the two-sided heuristic?
2. Loss: how does the output of the two-sided heuristic compare with the no-forged arm (Arbitrum
   One, Optimism, Base) and with the restricted heuristic E_minus (Arbitrum One, Optimism)?
3. The pairs that the theorem leaves to an injector: how many pairs have a drawing transaction but
   are not candidate pairs (set N of section 5)?
4. How many forged, unresolved and owner-caused pairs have a drawing transaction?
5. Data checks: transactions returned, decoded, with the matching Transfer log, and failing each
   condition; agreement of a sample with a second source.

## 2. Data

Per chain, one HyperSync transaction query (the module `analysis/src/fetch_hypersync_tx.py`, its
pagination loop and its no-progress guard; no other HyperSync client runs at the same time):

- selection: `to` in the registry contracts of record (the `inputs_described.registry.contracts`
  of `results/reference_<chain>_<window>.json`: 8 on Arbitrum One, 8 on Optimism, 6 on Base),
  `sighash` 0x23b872dd (`transferFrom(address,address,uint256)`), `status` 1;
- blocks from 0 to the last block of the window of record, inclusive (Arbitrum One 491701806,
  Optimism 155265270, Base 49743280);
- transaction fields: hash, block number, transaction index, from, to, input, status, type;
- join mode JOIN_ALL, with the log fields log index, address, topics 0 to 2, data and transaction
  hash, so that every log of every selected transaction comes back.

The pull is written as parquet under `/Volumes/Crucial X9/forged_edges_runs/e15/<chain>/` with a
manifest (row counts, rounds, block range reached, SHA-256 of each file). A pull that does not reach
the last block raises. A transaction whose logs are missing from the response (no log at all,
although its status is 1) is counted and set aside, not dropped silently.

Second source: from each chain a sample of 200 selected transactions (seeded draw, seed 15) is asked
again from a public endpoint of record (`eth_getTransactionByHash` and
`eth_getTransactionReceipt`). Sender, target, input, status and the Transfer logs must agree. A
contradiction aborts the run. Transactions that the endpoint does not return are counted.

## 3. Drawing transactions

A selected transaction t draws for (o, s) if all of the following hold:

1. status 1;
2. input of exactly 100 bytes: the selector 0x23b872dd and three 32-byte words; the first two words
   have their twelve high bytes zero (o and g), and the third (w) is positive;
3. s = from(t), and s differs from o;
4. the logs of t contain a Transfer log (topic 0 of `Transfer(address,address,uint256)`, three
   topics, 32 bytes of data) emitted by to(t), with topic 1 equal to o, topic 2 equal to g and data
   equal to w.

Each transaction that fails is counted under the first condition it fails. Inputs longer than 100
bytes (for example with appended data) are counted and do not draw.

## 4. The two-sided heuristic and its comparisons

The candidate pairs, classes and arms are those of the frames of `pair_frame.py` (as rebuilt by
`export_pairs.rebuild` and checked against the artefacts of record). The two-sided arm keeps the
candidate pairs (o, s) for which some transaction draws. Its output is computed by
`self_authorization.heuristic` with the limit of ten, and compared by `self_authorization.compare`
(three shares and the reading words moves, small, barely):

- with the no-forged arm, on Arbitrum One, Optimism and Base;
- with E_minus (`reference_checks.arm_masks`), on Arbitrum One and Optimism.

The reading of question 2 is the word of the comparison rule. It measures what the two-sided
heuristic drops relative to each arm, not the true loss, which needs a ground truth that the study
does not have. Reported beside it: the pairs of the two-sided arm, how many are kept, how many
entities and clustered addresses its output has, and the share of the kept pairs of the no-forged
output and of the E_minus output that are in the two-sided arm.

## 5. The set N (question 3)

N holds the pairs (o, s) with a drawing transaction that are not candidate pairs, with o and s not
known to be other than active EOAs (by the account kinds of the run of record; an account outside
that cache counts as possibly active, so N is an upper bound) and s not a labelled exchange.
Reported: the size of N, and how many of its pairs have both accounts in the cache as active EOAs.
No reading. If N is empty, the corollary of the theorem applies to the data without exception.

## 6. Classes (question 4)

Among the candidate pairs with a drawing transaction: how many are owner-caused, forged and
unresolved, and how many of each are kept in the two-sided output. No reading. A forged pair with a
drawing transaction is a pair whose records the attribution found not to be the owner's but whose
spender spent an allowance of the owner by its own transaction.

## 7. Re-derivation

A separate script, `verification/rederive_two_sided.py`, written from this document alone and
sharing no code with the run script, reads the pulled parquet files and the frames, decodes the
transactions with its own code, and recomputes: the counts of section 3, the pairs of the two-sided
arm per class, N, and the kept pairs, addresses and entities of the two-sided output with its own
union-find and degree limit. Every count must agree; a disagreement is reported in the result and
in the manuscript.

## 8. Formal statement

The manuscript states (A3) and the theorem with its corollary, and their proofs, before the results
of this part are read. They are checked independently before they are committed.

## 9. What is not done

No state is read: (A3) is assumed for the registry tokens, as (A0) to (A2) are, and is not
audited; it fails for a token that takes its caller from a trusted forwarder (ERC-2771) or lets an
account move tokens without an allowance. A spender that draws through a contract, a batch or code
delegated at its address is not seen (loss only). Base has no E_minus arm. No injection is run.

## 10. Order

1. Commit and timestamp this document; wait for the anchor.
2. Commit the run script, the re-derivation and their tests (synthetic data only).
3. Pull, one chain at a time, printing row counts and rounds only.
4. Run, then the re-derivation; then the manuscript.

## 11. Changes after timestamping

None yet.
