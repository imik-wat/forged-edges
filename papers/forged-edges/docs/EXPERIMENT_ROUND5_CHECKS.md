# E16: post hoc checks of the two-sided heuristic, the restricted arms, transaction types, designators and the registry contracts (design)

Status: fixed on 2026-12-06. Nothing below has
been run, and no quantity named here has been computed, apart from counts that artefacts of record
already publish (cited where used). Every part is added after the results of E1 to E15 were known
and is reported as such. This version is committed and timestamped (OpenTimestamps,
`EXPERIMENT_ROUND5_CHECKS.md.ots`), and the anchor is awaited before the first run. After that, only
operational parameters may change, recorded in the script header and in section 9.

## 1. Questions

1. E15 rejects a transaction whose input is longer than the call (1,028,992 on Base, 158 on Arbitrum
   One, 0 on Optimism in the runs of record). How do the results of E15 change if trailing bytes
   are ignored?
2. How do the restricted arms compare with the four simpler filters on the counts of the filter
   table (forged pairs kept, forged pairs in the output, owner-caused pairs removed, owner-caused
   pairs of the raw output missing from the output)?
3. Of the pairs that rest only on records of transactions the owner sent, how many rest only on
   transactions that are not ordinary (L1-to-L2 or Arbitrum Classic types), which the model does
   not cover?
4. Did owners and spenders of forged pairs hold an EIP-7702 designator at the blocks of their forged
   records, and not only at the later lookup of E14?
5. Which registry contracts are proxies, how often were they upgraded during the windows, and does
   the code current at the end of each window meet the checked points of (A1), (A2) and (A3)?

## 2. Scope

Arbitrum One, Optimism and Base, the windows of record, the limit of ten, the frames of
`pair_frame.py` as rebuilt by `export_pairs.rebuild` and checked against the artefacts of record.
Arms by `reference_checks.arm_masks`, outputs by `self_authorization.heuristic`, comparisons by
`self_authorization.compare` (three shares, reading words). Parts that need the E8 columns run on
Arbitrum One and Optimism only; Base is named where it is included.

## 3. Part 1: E15 with trailing bytes ignored (question 1)

The pull of E15 (files and SHA-256 of its manifests, unchanged). Condition 2 of section 3 of
`EXPERIMENT_TWO_SIDED.md` is replaced by: the input is at least 100 bytes long and its first 100
bytes are the selector 0x23b872dd and three 32-byte words as in that condition; any further bytes
are ignored. All other conditions, the arms, the comparisons, the set N and the classes are those of
E15. Reported for each chain: the counts of section 3 of E15 under the new condition; the pairs, kept
pairs, addresses and entities of the variant arm; its comparisons with the no-forged arm and (Arbitrum
One, Optimism) with E_minus; the share of the kept pairs of each reference output that are in the
variant arm; N; the classes; and the comparison of the variant output with the E15 output of record.
The same separate re-derivation as E15 (`verification/rederive_two_sided.py`), given an option for
this condition that is written from this section alone, recounts these counts. The variant
reads the call as a token that decodes its arguments with the Solidity ABI and ignores trailing
calldata would; whether each registry token does so is part of question 5 (Q6). No reading beyond the
comparison rule.

## 4. Part 2: the restricted arms beside the filters (question 2)

For the arms E_minus, E and V_sent_registry (E14: E_minus with records of transactions the owner
sent counted only for registry tokens), on Arbitrum One and Optimism, the four counts of each filter
in `results/defence_baselines_<chain>_<window>.json` (`forged_pairs_kept`,
`forged_pairs_in_its_output`, `owner_caused_pairs_removed`,
`owner_caused_pairs_of_the_raw_output_missing_from_its_output`), with the class of each candidate
pair taken from the frame as in that script, and the comparison of each arm's output with the
owner-caused output. Before any count is formed, the script checks that the frame's owner-caused
count and the raw output equal those of the filter artefact. A second, separate count of the same
four numbers is made by a re-derivation written from this section alone. No reading: the counts use
the attribution's own classes, which are not ground truth.

## 5. Part 3: transaction types (question 3)

Population: on Arbitrum One and Optimism, the pairs of the E_minus arm whose only evidence is
$E_{\mathrm{sent}}$ (no positive registry record, no permit evidence, no code evidence); on Base, the
pairs of the owner-caused arm with no positive registry record and no allowance-spent record. From
each population, 1,000 pairs are drawn uniformly with seed 16 (all pairs if fewer). For each drawn
pair, every record of class owner sent is taken with its transaction hash from the caches of record,
and the transaction is read with `eth_getTransactionByHash` from the public endpoints of record of
the chain. The type is the field `type` of the answer.

Ordinary types: 0x0, 0x1, 0x2, 0x4. Reported per chain: pairs drawn, transactions read, unanswered,
counts by type, and the pairs all of whose owner-sent transactions have a type that is not ordinary,
with a Wilson 95% interval of their share of the population. On Arbitrum One also the records in
blocks below the Nitro genesis block 22,207,818 among those read. An answer whose hash, sender or
block differs from the cache aborts the run. More than 1% unanswered transactions abort the run. No
reading.

## 6. Part 4: designators at the blocks of forged records (question 4)

For every forged record of each chain (6,863 on Arbitrum One, 57,462 on Optimism, 3,368 on Base in
E14), its owner and spender: the code at the end of block b - 1 and at the end of block b, b the
block of the record, by `eth_getCode` from the endpoints that serve historical state (Arbitrum One:
`arbitrum-one.public.blastapi.io`; Optimism: `mainnet.optimism.io`; Base: `mainnet.base.org`; others
of the list of record as fallbacks). An account holds a designator at a block if its code is 23 bytes
long and starts with 0xef0100; any other non-empty code is reported separately. Reported per chain:
(account, block) pairs asked, answered; accounts holding a designator at some record block; records
whose owner or spender held one at b - 1 or b; accounts with other code. More than 1% unanswered
aborts the run. No reading.

## 7. Part 5: the registry contracts (question 5)

For each registry contract of record (8 on Arbitrum One, 8 on Optimism, 6 on Base):

(a) At the last block of the window, the storage slots of EIP-1967 (implementation, beacon, admin)
and of the older OpenZeppelin unstructured-storage proxy (implementation key
`keccak256("org.zeppelinos.proxy.implementation")`), by `eth_getStorageAt`, and the code hash of the
contract and of any implementation found.

(b) Over the window, one HyperSync log query (one client, no other running): address in the
contracts, topic 0 in `Upgraded(address)`, `BeaconUpgraded(address)`, `AdminChanged(address,address)`.
Reported per contract: the number of each event and their blocks.

(c) For each distinct implementation found in (a) (or the contract itself when it is not a proxy),
the verified source from a public Blockscout instance of the chain, read against this checklist; an
answer records the file and lines it rests on:
- Q1: does `transferFrom` called by an account other than the owner require and reduce an allowance
  of the owner for the caller (an infinite allowance not reduced counts as yes)?
- Q2: is the caller of `transferFrom` taken from anything other than `msg.sender` (ERC-2771 or
  similar)?
- Q3: can an account other than the owner move the owner's tokens without an allowance, and through
  which function and role (for example bridge burns, blocked-funds seizure)?
- Q4: can an allowance of an owner be set other than by `approve`, `increaseAllowance`,
  `decreaseAllowance`, `permit` or `transferFrom`?
- Q5: does every change of an allowance emit an Approval event?
- Q6: does `transferFrom` ignore calldata after its three arguments?
Two separate readings are made, the second without sight of the first, and their disagreements are
reported. Implementations that preceded an upgrade in (b) are not read, and this is reported with the
number of upgrades. No reading word: the answers state what the current code does, not what earlier
code did.

## 8. Not done

No new pull apart from the log query of part 5 (b), the transaction reads of part 3 and the code and
storage reads of parts 4 and 5. No ground truth is added. No injection. The restricted arm with
$E_{\mathrm{sent}}$ for registry tokens only is reported from E14 as it stands.

## 9. Changes after timestamping

1. 6 Dec 2026, operational: the first run of part 3 on Optimism aborted under the rule of section 5
   (1,022 of 1,022 reads unanswered). A diagnostic found that `mainnet.optimism.io` answers no
   JSON-RPC batch of more than ten calls and `optimism.drpc.org` none of more than one, while single
   reads of the same transactions were answered. The batch size for these two endpoints is now 10
   and 1 (`BATCH_BY_URL` in the script); nothing else changes. No outcome of part 3 on Optimism
   existed before the change. Parts 1 to 3 on the other chains were run with batches of 100.
2. 6 Dec 2026, operational: the second run of part 3 on Optimism aborted under the same rule (32 of
   1,022 reads unanswered). A diagnostic read the unanswered transactions one by one and every one
   was answered, so the failures were transient. The script now makes up to three passes over the
   endpoint list, ten seconds apart, while reads stay unanswered (`ROUNDS`, `ROUND_PAUSE_S`); the
   1% rule is unchanged. No type was read before the change. Runs already of record (part 3 on
   Arbitrum One and Base, part 5 on Arbitrum One) answered every read in the first pass.
3. 6 Dec 2026, clarification of section 7 (c): on Arbitrum One two registry tokens are beacon
   proxies (only the EIP-1967 beacon slot is set). Part (a) reads the beacon address, and the code
   that such a token runs is that of the address the beacon's `implementation()` returns. That
   address, read by `eth_call` at the last block of the window, is the unit read under (c)
   (`scripts/round5_reading_targets.py`, written after the results of (a) and (b) were known).
   The two readings get the units of `results/e16_reading_targets.json` and the checklist of
   section 7 (c) unchanged.
4. 6 Dec 2026, source of the code read under section 7 (c): `arbitrum.blockscout.com` and
   `base.blockscout.com` answered every request of both readings with an HTTP 403 challenge page,
   and `optimism.blockscout.com` redirected to `explorer.optimism.io` (also Blockscout). Each
   reading, separately, took the verified source of the 13 Arbitrum One and Base units from the
   Sourcify API instead (8 exact matches, 5 partial matches, where the metadata hash differs) and
   followed the Optimism redirect. Both readings record the source of each unit. The checklist is
   unchanged. The comparison of the two readings is `results/e16_reading_comparison.json`
   (`scripts/round5_reading_compare.py`).
5. 6 Dec 2026, operational: the first run of part 4 on Arbitrum One was stopped after about twenty
   minutes without a result. A diagnostic showed that `arbitrum-one.public.blastapi.io` refused
   about a quarter of the calls of each batch of 100 under a compute limit per second, and the
   fallback `arb1.arbitrum.io` serves no historical state, so each refused batch waited through the
   retries. `mainnet.base.org` limits calls to 25 per second. The script now sends batches of 25
   with 0.25 s between them to the first, 20 with 1.2 s to the second and 10 with 0.1 s to
   `mainnet.optimism.io`; at these paces every call of a test of 1,000 to 4,000 calls was
   answered. No code kind of part 4 was read before the change. Part 3 on Arbitrum One and Base and
   part 5 (a), already of record, answered every read without it.
6. 6 Dec 2026, operational: the first Optimism run of part 4 (229,802 reads, against 27,439 on
   Arbitrum One and 13,392 on Base, which answered every read) was stopped after three and a half
   hours without a result. `optimism.drpc.org` refused every call under its public rate limit, and
   it takes batches of one, so each read that `mainnet.optimism.io` left unanswered waited through
   the retries there before the next pass. Part 4 on Optimism now asks `mainnet.optimism.io` only,
   in the passes of change 2; the 1% rule is unchanged. No code kind of the Optimism run was read
   before the change.
7. 6 Dec 2026, operational: the second Optimism run of part 4 (change 6) was stopped after nearly
   four hours without a result. `mainnet.optimism.io` answered calls of a batch with error -32016
   (requests per second of the IP exceeded), and a diagnostic measured about nine answered calls
   per second sustained; the other public endpoints tried for Optimism serve no historical state
   without a token or have closed. The script now sends again, after five seconds and up to six
   times, the calls of a batch refused for rate; sends batches of 10 one second apart to
   `mainnet.optimism.io`; and stores each answer of part 4 as it arrives, so that a restarted run
   asks only for the reads not yet answered (the code of an account at a past block does not
   change). The result records how many answers came from earlier attempts. The 1% rule is
   unchanged. No code kind of the Optimism runs was read before the change.
   The first attempt under this change answered every read, but at about 5.5 calls per second;
   after its first 5,100 stored answers it was stopped and restarted with batches half a second
   apart (about 8.9 answered calls per second in the diagnostic), reusing those answers.
   The restarted attempt was stopped at 05:00 CET on 7 Dec 2026 by a scheduled pause of all runs,
   with 180,900 answers stored and no result written, and was started again
   unchanged at 14:52 CET the same day; it asked the remaining 48,902 reads and wrote the result.
   No code kind of the Optimism run was read before the result was written.
