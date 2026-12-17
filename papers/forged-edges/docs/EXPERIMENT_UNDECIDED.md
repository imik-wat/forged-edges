# E8: the undecided pairs and the loss of the restricted heuristic (design)

Status: fixed on 2026-11-23, with decisions A1 to A4 as proposed in section 10.
Drafted the same day. Nothing below has been run. No record of an undecided pair has been looked at
beyond the counts that the artefacts of record already publish (listed in section 2). This
version is committed and timestamped (OpenTimestamps, `EXPERIMENT_UNDECIDED.md.ots`), and
the anchor is awaited before the first lookup of the pilot. After that, only the operational
parameters of section 6 may change, and any change is recorded in the script header.

## 1. Question

The restricted heuristic, C4, is a version of the self-authorization heuristic that keeps only
candidate pairs the named owner is shown to have caused (the `owner_caused` arm of
`approval_attribution.py`). Two things are missing before the paper can claim it:

1. **The loss.** What does the restriction drop that is not shown to be forged? Today that is every
   `unresolved` pair: 9,354 candidate pairs on Arbitrum (333 in the raw output) and 1,650 on
   Optimism (181).
2. **Resolution or a bound.** Can more of those pairs be decided by evidence that a stranger cannot
   produce, and how large is the loss that remains?

E8 answers both with two kinds of new evidence that need no trust in the token's code. It also adds
a check that the `forged` class itself is sound, and, as a sensitivity only, one kind that does
need such trust.

## 2. What is already known (artefacts of record, limit of ten)

| | Arbitrum | Optimism |
|---|---|---|
| unresolved pairs / in the raw output | 9,354 / 333 | 1,650 / 181 |
| their records in the output | 939 (922 `emitter_controlled`, 17 `unexplained`) | 510 (500, 10) |
| of positive value / sent by the named spender | 838 / 895 | 480 / 322 |
| by token: registry / decorated impersonator / other | 17 / 163 / 759 | 10 / 70 / 430 |
| distinct tokens | 172 | 52 |
| forged pairs / their records | 4,880 / 6,899 | 30,797 / 60,866 |
| tokens in the registry | 8 | 8 |
| `owner_caused` arm against `no_forged` | not computed | not computed |

Sources: `results/approval_attribution_*_w0-*.json` (`pairs`, `unresolved_pairs`, `records`).

Almost every undecided record comes from a token outside the registry. Under the model, such a
token decides what it emits, so neither its logs nor its state can show who caused a record. Only
evidence that depends on the owner's key can.

## 3. New evidence

E8 adds to the kinds of `approval_attribution.py` (unchanged otherwise). It asks every record of
every `unresolved` pair, and every record of every `forged` pair for check F1.

**R1 `owner_signed`: a permit signature by the owner.**

- *Test.* The record's transaction input contains an encoding of an EIP-2612 permit, or a DAI-style
  permit, that names the record's owner and spender, at any byte offset (so permits passed through a
  router or a multicall are found). Its signature must recover to the owner.
  - EIP-2612: owner, spender, value, deadline, v, r, s.
  - DAI-style: holder, spender, nonce, expiry, allowed, v, r, s.
- *Digest.* Built with the domain separator that the record's token returns (`DOMAIN_SEPARATOR()`
  at block b-1). The nonce is `nonces(owner)` at b-1, or one of the next three, to allow several
  permits by one owner in a block. For a DAI-style permit, the nonce in the struct is used.
- *Why a stranger cannot produce it.* Recovery to the owner requires the owner's key, whatever the
  token's code returns. A stranger can at most replay a permit the owner really signed for that
  spender. That adds no pair the owner did not authorise, so the pair-level guarantee of C4 holds.
- *Scope.* Any form that is not recognised leaves the record as it was. R1 is sufficient evidence,
  not necessary evidence.

**R3 `owner_code`: the owner's delegated code ran.**

- *Test.* The record's transaction was sent *to* the owner's address and was not sent by the owner.
- *Why that means delegated code.* An account without code executes nothing. The owner is an active
  account without contract code (`account_status.py` classes an EIP-7702 delegation designator by
  its nonce). So a transaction addressed to the owner that emits token logs means the owner held a
  delegation at that block, which only the owner's key can set.
- *Assumption, stated in the artefact.* What the delegated code does is attributed to the owner.
- *Scope.* A call that reaches the owner's code from another contract, for example through an
  ERC-4337 entry point, has another `to` and is not seen (see check D2).

**F1: is the `forged` class sound?** A record of a forged pair whose transaction was sent to its
owner's address would be the owner's code acting, not a stranger. E8 counts such records.

**R2 `listed_token`: trust in a listed token's code (sensitivity only, never the primary).** Tokens
on a pinned public list are treated as the registry is treated:

- a positive value counts as the owner's;
- `allowance_spent` and `stranger_zero_transfer` apply to them.

List: Uniswap Labs Default token list from `https://tokens.uniswap.org`, version 22.34.0 of
2026-11-19 (227 tokens on chain 42161, 68 on chain 10). Copy saved on 2026-11-23 in
`/Volumes/Crucial X9/forged_edges_runs/e8/tokenlist/`, SHA-256 `77b736ee...c395be`. The file states
no licence, and the GitHub repository `Uniswap/default-token-list` returns Not Found. So the list
is read and not shipped, as with the exchange labels. R2 needs no lookup: the receipts are cached.

## 4. Classes, arms and comparisons

- **Pair classes.** The first rule that applies, as in the attribution. `owner_caused'` = owner-caused
  under the old kinds or under R1 or R3. `forged'` = forged and not contradicted by F1.
  `unresolved'` = the rest.
- **Arms**, clustered with the unchanged heuristic at the limit of ten:
  - `no_forged` and `owner_caused`: the old classes;
  - `no_forged'` and `owner_caused'`: after R1, R3 and F1;
  - `no_forged''` and `owner_caused''`: after R1, R3, F1 and R2.

  At the limits 5, 20 and 50 of E9 the same arms are computed, as a description only.
- **The loss of the restricted heuristic.** The comparison of `no_forged` with `owner_caused`, by the
  rule of `self_authorization.py` (shares of kept pairs, clustered addresses and entities that
  differ). `no_forged` keeps every pair not shown to be forged, so this is the largest loss the
  restriction can have under the classes. The true loss is not measured, because there is no
  ground truth of common control.

## 5. Readings, fixed with this file

**F1. Soundness of `forged`.**
- "holds" if no record of a forged pair comes from a transaction sent to its owner's address;
- "contradicted for N pairs" otherwise. Those pairs move to `owner_caused'`, the E8 arms use the
  corrected classes, and the replication reading of the attribution is not read again.

**L0. Loss before resolution.** `no_forged` against `owner_caused`, read barely / small / moves.

**L1. Loss after resolution, the finding of E8.** `no_forged'` against `owner_caused'`, read the same
way. In the text:
- barely: "loses at most a negligible part";
- small: "loses at most a small part";
- moves: "loses a material part, at most ...".

**R. Resolution.** Without a threshold: the unresolved pairs that R1 and R3 make the owner's, among
candidates and in the raw output, each kind on its own and together.

**S. Sensitivity R2.** The same comparisons with the `''` arms, together with how many pairs R2
turns into `owner_caused''` and into `forged''`. Always labelled "trusts the code of N listed
tokens", and never in place of L1.

**D1.** What stays undecided in the output after R1 and R3: kinds, token class, value, whether the
named spender sent it, distinct tokens.

**D2 (Optimism only).** Call traces of the transactions behind the records in the output.
- They show records whose emitting call was made by the owner's address but which R3 missed (a
  description of R3's blind spot).
- Arbitrum cannot be traced on the public endpoints probed on 2026-11-23:
  - drpc answers "historical state is not available" for a transaction at block 463,473,898;
  - blastapi and `arb1.arbitrum.io` have no trace method;
  - tenderly's gateway was rate-limited at the probe and is untested.
- On Optimism, drpc traced one cached transaction at block 124,147,814 (after Bedrock).

No reading is tested. Like those of E11, the readings are descriptive.

## 6. Data and lookups

- **Transaction bodies** (`eth_getTransactionByHash`: from, to, input, type), one per transaction
  behind the records of section 3, cached in `data/transactions/<chain>.jsonl`. A body is accepted
  only if it carries the hash asked for and the same sender as the cached receipt.
  - Arbitrum: blastapi.
  - Optimism: the four-endpoint group of E11.
  - A fixed sample is asked again from another endpoint; any difference in from, to or input raises.
  - Expected volume, in records:
    - Arbitrum: about 33,000, that is about 26,000 behind unresolved pairs (extrapolated from the
      2.8 records per pair in the output) and 6,899 behind forged pairs.
    - Optimism: about 65,500, that is about 4,600 and 60,866.

    Distinct transactions are fewer, since forged records are sent in batches.
- **State calls**, only for records with a candidate permit encoding: `DOMAIN_SEPARATOR()` and
  `nonces(owner)` at b-1, with the WETH canaries and endpoint table of E11.
- **Traces** (D2): drpc `debug_traceTransaction` (callTracer with logs), Optimism after Bedrock, only
  for the records in the raw output (at most about 520 transactions).
- **Operational parameters that may change after the pilot:** batch sizes, paces, passes, the size
  of the audit sample.

## 7. Checks, tests, re-derivation

**Validation of the artefact:**
- every transaction body is answered;
- every body agrees with its receipt's sender;
- the audit checked something;
- at the old classes, the arms equal the attribution artefact of record;
- the classes add up, and the arms are nested.

**Tests (no network)**, each against a plain reference, as for E9:
- keccak-256 on its published values;
- signature recovery on the published EIP-155 example (key, hash, v, r, s, address);
- permits signed in the test and found in direct calls, in multicalls and at odd offsets;
- a permit of another owner or spender, a wrong signature, a replay, a DAI-style permit;
- a transaction sent to the owner;
- F1 with one contradicted pair.

**Re-derivation** (`verification/`, imports nothing from `scripts/`), built on
`rederive_attribution.py`:
- part 1 recomputes the new classes from the cached transaction bodies with its own decoding and
  its own signature code (decision A3), and recounts the arms;
- part 2 fetches, from a provider that did not serve the cache, the raw transaction of every record
  that R1 or R3 resolves in the output, and checks it again.

## 8. What E8 cannot show

- That an unresolved pair is not the owner's. L1 is an upper bound on the loss.
- Any permit form other than the two standard ones (bytes signatures, compact signatures, Permit2,
  ERC-1271).
- Calls into delegated code from other contracts (R3's blind spot; D2 describes it on one chain).
- The attribution of a delegate's behaviour to the owner is an assumption of R3, stated in the
  artefact.
- R2 trusts token code that the paper does not audit.

## 9. Order

1. Decisions A1 to A4.
2. Commit, timestamp, wait for the anchor.
3. Script and tests.
4. Pilot on the two newest Arbitrum chunks (output under `forged_edges_runs/`, not a result).
5. Arbitrum run of record.
6. Re-derivation.
7. Optimism run of record.
8. README.

Estimate: a day of building, then a few hours of lookups per chain.

## 10. Decisions (2026-11-23: yes to A1, A2, A3 and A4 as proposed)

- **A1.** Does R3 (delegated code) count as the owner's in the primary arms?
  *Proposed: yes*, with its assumption stated; its pairs are also reported on their own.
- **A2.** Is the listed-token sensitivity R2 wanted, with the Uniswap default list as the list?
  *Proposed: yes*, as a sensitivity only.
- **A3.** Signature code.
  *Proposed:* pure Python in the script (no new package; tested on the published EIP-155 vector),
  and in the re-derivation libsecp256k1 through `coincurve` plus `pycryptodome` for keccak, two
  small packages installed into the venv on the external drive. That makes the two
  implementations independent. Alternative: no install, and a second pure-Python implementation in
  the re-derivation.
- **A4.** Is D2 (Optimism traces) wanted as a description?
  *Proposed: yes*, limited to the records in the output.
