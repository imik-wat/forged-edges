# E13: reference comparisons for the forged pairs and the restricted heuristic (design)

Status: fixed on 2026-12-04. Nothing below has been run.
No quantity named here has been computed, apart from the counts that the artefacts of record
already publish. This version is committed and timestamped (OpenTimestamps,
`EXPERIMENT_REFERENCE.md.ots`), and the anchor is awaited before the first run. After that, only
operational parameters may change, recorded in the script header and in section 9.

## 1. Questions

1. Null comparison: does removing the forged pairs change the output more than removing an equal
   number of other candidate pairs with the same degrees?
2. Concentration: is the change carried by one sending account, or by one token?
3. Reference sets that do not come from the attribution: on pairs whose two accounts an outside
   source places in clusters of common control, how often does each arm link accounts of one
   cluster and how often accounts of different clusters? How many of the forged pairs classed as
   address poisoning does each arm keep?
4. Evidence: what does each kind of evidence add, from a rule that keeps a pair only on a positive
   registry record or a transaction the owner sent ($E_{\mathrm{pos}} \lor E_{\mathrm{sent}}$) up
   to $E$, and how do $E^{-}$ and $E$ compare with the no-forged arm?
5. Description of Base: which tokens and which called contracts carry the forged records there.

## 2. Scope

Arbitrum One, Optimism and Base, the windows of record of the attribution
(`approval_attribution_<chain>_w0-*.json`), the limit of ten. Parts that need E8 or E11 columns
(question 4, the filters in question 3) run on Arbitrum One and Optimism only. Candidate pairs and
columns as rebuilt by `export_pairs.rebuild`, offline, checked against the artefacts of record.

## 3. Comparison

Two outputs are compared by `self_authorization.compare` (three shares over the union, reading
words moves, small, barely by the rule of record). "The no-forged comparison" is the raw arm against
the no-forged arm.

## 4. Null comparison (question 1)

- Strata: owner out-degree and spender in-degree in the candidate set, each in {1, 2 to 10, more
  than 10} (nine strata). The forged pairs give the number to draw from each stratum.
- A draw removes, from the raw arm, that number of non-forged candidate pairs from each stratum,
  uniformly without replacement. If any stratum holds fewer non-forged pairs than it must give, the
  strata are coarsened to {at most 10, more than 10} for both degrees; if that fails too, the draw
  is unstratified. The level used is reported.
- R = 1,000 draws, seed 20261204. Each draw is compared with the raw output as above.
- For each share, p = (1 + number of draws with a share at least the observed one) / (R + 1).

Reading, per chain and share: "exceeds matched removal" if p is at most 0.05, "does not exceed"
otherwise. The share of draws whose reading is moves is reported beside it.

## 5. Concentration (question 2)

The sending account of a forged record is the sender of its transaction (the receipt's `from`), as
in the counts of record. Leaving out account $a$ treats every record sent by $a$ as not forged: a
forged pair with a record sent by $a$ goes back into the no-forged arm. The same is done for each
token. For each chain whose no-forged comparison reads moves:

Reading: "carried by one account" if leaving out some account makes the no-forged comparison read
other than moves, "not carried by one account" otherwise; the same for tokens. The smallest share
reached, and the number of accounts (tokens) whose removal changes the reading, are reported.

## 6. Reference sets (question 3)

### 6.1 Clusters of the Hop airdrop

- Source: the issues of the public repository `hop-protocol/hop-airdrop` labelled "Valid Report"
  (any state), fetched through the GitHub REST API; each holds a cluster of addresses that the
  reporter attributes to one controller and that the Hop team accepted. Snapshot with number,
  update time and body of every issue, its SHA-256 and the time of the fetch, kept outside the
  release (the repository has no licence that allows redistribution); `SOURCE.json` records the
  query and the digest.
- Parsing: the addresses (0x and 40 hexadecimal characters, lower case) in the section that begins
  with a heading line "Related Addresses" and ends at the next heading line. An issue without such
  a section contributes nothing and is counted. Reports that share an address are joined.
- An externally owned account at one address is controlled by one key on every chain, so a
  cluster applies to the candidate addresses, all of which are active EOAs by construction.
- Per arm (raw, no-forged, the owner-caused arm of record, $E_{\mathrm{pos}} \lor E_{\mathrm{sent}}$,
  $E^{-}$, $E$, and the four filters of E11): kept pairs with both ends in clusters, split into same
  cluster and different clusters; the share of same cluster with a Wilson 95% interval; output
  entities holding addresses of two or more clusters.

Reading: "uninformative" if the raw output has fewer than 30 kept pairs with both ends in clusters;
otherwise the counts are reported with no further reading.

### 6.2 Forged pairs classed as address poisoning

The forged pairs whose `fs_class` is poisoning (Arbitrum One and Optimism, the columns of the
released pair lists, joined by pseudonym with the key of the release). Per arm, how many are kept.
No reading.

## 7. Evidence (question 4)

Arms, by the evidence kinds of each pair (`evidence_kinds.pair_evidence` with the R1 and R3 flags
of E8, and the class bits): B0 = $E_{\mathrm{pos}} \lor E_{\mathrm{sent}}$; B1 = B0 with
$E_{\mathrm{spent}}$ (the owner-caused arm of record); $E^{-}$ = B0 with $E_{\mathrm{sig}}$ and
$E_{\mathrm{code}}$; $E$ = all. Each is compared with the no-forged arm. B1 and $E$ must reproduce
the E8 artefact. The readings are words of the comparison rule and are reported as computed after
the results of E8.

## 8. Description of Base (question 5)

Tokens of the forged records with their counts; the `to` of their transactions, fetched from public
Base endpoints with the fetcher of `undecided_pairs.py` (two passes, an audited sample from a second
endpoint), with counts; for the contracts that carry most records, the name verified at a public
block explorer. No reading.

## 9. Changes to this design

- 2026-12-04, operational, after the runs of record on Arbitrum One and Optimism and before any
  result on Base: the first run on Base stopped with HTTP 403 from the public block explorer of
  section 8 and wrote no result. A refusal of the explorer is now recorded per address and the
  description of section 8 goes on without that name. No quantity, rule or reading changes.
