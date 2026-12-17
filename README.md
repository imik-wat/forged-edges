# Forged Token Events and Address Clustering on Optimistic Rollups: artefacts

Code and data that recompute the results of the paper "Forged Token Events and Address Clustering
on Optimistic Rollups" (Kaczyński, Glet and Pontaza Rodas, submitted to IEEE Transactions on
Information Forensics and Security).

## Contents

- `papers/forged-edges/scripts/`: the scripts that wrote the shipped result files, and the stages
  that fetch their inputs (Approval logs, account kinds, receipts). The header of each script
  states its question, method, rules, inputs, outputs, checks and limitations; `--help` lists its
  options.
- `papers/forged-edges/verification/`: the independent re-derivations (`rederive_*.py`), their
  reports (`rederive_*.json`), the comparisons of the re-derivations with the runs of record
  (`compare_*.py`, `compare_*.json`), and `recount_from_pairs.py`, which recomputes the counts of
  the result files from the pseudonymised pair lists of the data record.
- `papers/forged-edges/results/`: the result files the paper's numbers are read from. Each holds a
  manifest and a validation block.
- `papers/forged-edges/docs/`: eleven design documents (`EXPERIMENT_*.md`), their OpenTimestamps
  proofs (`*.ots`), and `DOCUMENT_DIGESTS.json` (see below).
- `papers/forged-edges/data/labels/*/SOURCE.json`: the pinned sources of the exchange-address lists
  and of the Hop airdrop reports.
- `analysis/src/` and `analysis/config/tokens.json`: the shared modules the scripts import (log
  decoding, the token registry, the lookalike rule) and the token registry of the rollups.
- `papers/forged-edges/config/tokens_eth.json`: the token registry of Ethereum, with its source.
- `RELEASE_MANIFEST.json`: SHA-256 and size of every file.

The data record (DOI: 10.5281/zenodo.25319213) holds `pairs_<chain>.csv.gz` and `pairs_<chain>.json` for
Arbitrum One, Optimism and Base: one row per candidate pair of the self-authorization heuristic,
with its class and the flags the result files count. The JSON file of each chain defines the
columns and gives the SHA-256 of its table. Two companion lists per chain hold added columns and the
Approval records of the pairs. There is no list for Ethereum.

## Reproducing the results

Level 1, from the data record (minutes, no network):

```bash
python -m venv .venv && . .venv/bin/activate && pip install -r requirements.txt
python -I papers/forged-edges/verification/recount_from_pairs.py --pairs-dir <data record> \
    --results-dir papers/forged-edges/results --out recount_report.json
```

The script recomputes every count of the result files that the pair lists determine, compares
each with the shipped value, lists the fields it cannot recompute and why, and exits with a
non-zero status on any difference.

The matched removals of E19, and the two checks made after them, are computed from the lists alone:

```bash
cd papers/forged-edges
python scripts/matched_controls.py <chain> --pairs-dir <data record>
python verification/rederive_matched_controls.py <chain> --pairs-dir <data record>
python scripts/control_checks.py <chain> --pairs-dir <data record>
python verification/rederive_control_checks.py <chain> --pairs-dir <data record>
```

`<chain>` is `arbitrum-one`, `optimism` or `base`. Each script writes to `results/` or
`verification/` beside it, so run it in a copy to keep the shipped files.

The recount in a container (`Dockerfile`: Python 3.11.13, the pinned requirements, a base image
pinned by digest):

```bash
docker build -t forged-edges .
docker run --rm --network none -v <data record>:/data:ro -v "$PWD/out":/out forged-edges
```

The report is written to `out/recount_report.json`. Any other script runs in the same image, for
example `docker run --rm forged-edges python -I papers/forged-edges/scripts/self_authorization.py
--help`; the header of the `Dockerfile` states what level 2 needs in addition.

Level 2, from the chains (days): fetch the Approval logs with `fetch_approvals.py` (HyperSync) or
`fetch_approvals_rpc.py` (public `eth_getLogs`), for Ethereum with `fetch_approvals_aws.py` and
`fetch_lookups_aws.py` (the public AWS dataset), then run `self_authorization.py` and
`approval_attribution.py`, and after them the other scripts, each with `--of-record`. The scripts
fetch account kinds, receipts, transactions and state from public endpoints, cache them, and ask a
second endpoint for a sample of the answers. The scripts that read Transfer logs
(`forged_senders.py`, `edge_provenance.py`, `dust_sweep.py` and those that import them) expect
them in `data/raw/hypersync/<chain>/`; from `analysis/`, `python -m src.fetch_hypersync --chain
<chain>` writes them there up to the chain tip (HyperSync, with a token in
`HYPERSYNC_BEARER_TOKEN`). Each script reads only the blocks of its window, which is in the name
of its result file. The re-derivations in `verification/` then recompute the runs without the scripts' code.

## What this release does not hold

- Addresses. Accounts in the pair lists are pseudonyms: the first 20 hexadecimal characters of
  HMAC-SHA256 under a key that is not released, of the chain name and the address. The same
  address has the same pseudonym within a chain. The caches of account kinds, receipts and state
  are not shipped because they hold the addresses; the scripts rebuild them from public endpoints.
- The exchange-address lists. Their sources are pinned by commit in `SOURCE.json`; one of them
  has no licence that allows redistribution.
- The snapshot of the Hop airdrop reports used as a reference set. Its repository states no
  licence; `data/labels/hop/SOURCE.json` gives the query, the time of the fetch and the SHA-256 of
  the snapshot, and `hop_clusters.py fetch` downloads it again (the reports may have changed
  since).
- The daily ETH/USD closing prices used to convert fees. The fee script reads them from
  `papers/forged-edges/data/prices/` (two CSV files and a `manifest.json` with their SHA-256) and
  states the expected format in its header.
- The two checklist readings of the code of the registry tokens (`results/e16_reading_A.json` and
  `results/e16_reading_B.json`). They quote verified source code of third parties and hold local
  file paths from that code's build metadata. Their comparison,
  `results/e16_reading_comparison.json`, is shipped; `round5_reading_compare.py` needs the two
  readings to run. The same holds for the two readings of the earlier implementations of the
  upgraded registry tokens (`results/upgrade_history_reading_A.json` and
  `results/upgrade_history_reading_B.json`), whose comparison is
  `results/upgrade_history_reading_comparison.json` (`round5_reading_compare.py --set
  upgrade_history`).
- The original design documents. The shipped copies differ from the originals only in sentences
  about the working process. `DOCUMENT_DIGESTS.json` gives the SHA-256 of each original and, for
  each OpenTimestamps proof, the SHA-256 it covers. Most proofs cover the original. Where
  `covers_the_original` is false, the proof covers an earlier version of that design, and the
  paper's supplementary material states what changed after it. The originals are available from
  the authors. A script
  that checks the digest of its design (`undecided_pairs.py --of-record`) reports a different
  design when run against the shipped copy; run it without `--of-record`.
- In a few scripts, sentences of comments and docstrings were edited in the same way.
  `RELEASE_MANIFEST.json` lists each edited file with the SHA-256 of the original, which is the
  digest a run of record recorded; the code is unchanged (the syntax trees without docstrings are
  identical). In nine files a string value was also changed, each listed in the manifest with its
  reason: the location of the price series in the fee script and in its two result files, the source
  of the Ethereum registry, and the wording of one help text and of two descriptions (each in a script
  and its result file).

## Licences

Code: MIT (`LICENSE`). Data, result files and reports: CC BY 4.0 (`LICENSE-DATA`).
