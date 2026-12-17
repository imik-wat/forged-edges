"""Transaction-level HyperSync queries -- the modality the Transfer-log corpus does not contain.

Why this is a sibling and not a flag on ``fetch_hypersync``
----------------------------------------------------------
``fetch_hypersync`` pulls Transfer LOGS into ``data/raw/hypersync/``. This module pulls
TRANSACTIONS, and writes (when it writes at all) to a separate tree. The separation is deliberate
and load-bearing: ``fetch_hypersync`` skips any chunk carrying a ``_DONE`` marker, so a
transaction-shaped pull aimed at the log tree would either report success having written nothing,
or -- with the markers removed -- overwrite 522 GB of irreplaceable data. The house pattern for
this is a sibling module (``nonfungible.py`` beside ``dataio.py``), never a mode switch.

What it makes available that logs cannot
----------------------------------------
The ERC-20 event ``from`` field is written by the emitting contract and is therefore chosen by the
adversary. The account that *invoked* the transaction is not in the logs at all. Everything about
who ran a campaign, and what it cost them, lives in transaction fields:

  FROM                      the invoking account -- the operator
  TO / SIGHASH / INPUT      the batching contract and the function called
  GAS_USED, EFFECTIVE_GAS_PRICE     the L2 execution fee actually paid
  L1_FEE, L1_GAS_USED, L1_GAS_PRICE, L1_BLOB_BASE_FEE, and the fee scalars   (OP-Stack)
  GAS_USED_FOR_L1           (Arbitrum Nitro's L1 surcharge accounting)
  CONTRACT_ADDRESS          the address created by a deployment transaction

THE PAGINATION TRAP
-------------------
HyperSync caps response SIZE, not row count, and signals truncation by returning
``next_block < to_block``. A truncated response can legitimately contain **zero rows** -- the
scan simply had not reached the blocks holding the requested data yet. Probes at 10,000 and
200,000 hashes both returned 0 rows for exactly this reason. A caller that treats one response as
the whole answer therefore concludes "these transactions do not exist", which is
indistinguishable from "this operator does not exist" and would silently delete operators from the
census. Every query here loops on ``next_block`` until the requested range is exhausted, and
``query_transactions`` reports how many round-trips that took so the cost is visible.

Failure modes
-------------
- Missing ``HYPERSYNC_BEARER_TOKEN`` raises rather than returning nothing.
- An unknown chain raises (the ``token_meta.rpc_for`` lesson: never fall through to another chain's
  endpoint, which would return real-looking data for the wrong network).
- A query that makes no forward progress raises instead of looping forever.
- Selection lists are chunked, because a selection is an OR over its list but ``from_`` and ``to``
  WITHIN one selection are ANDed -- see ``address_selections``.

Complexity: O(blocks scanned) server-side; O(returned rows) client-side.
"""
from __future__ import annotations

import asyncio
import os
from pathlib import Path

import hypersync
from hypersync import (
    BlockField,
    ClientConfig,
    FieldSelection,
    HypersyncClient,
    Query,
    StreamConfig,
    TransactionField,
    TransactionSelection,
)

from .fetch_hypersync import CHAIN_ENDPOINTS

# Measured practical batch size: per-hash cost flattens around here, and larger lists buy nothing
# because the binding constraint is response size, not list length.
SELECTION_CHUNK = 50_000

# Everything needed for operator attribution and full fee accounting on every supported stack.
# Fields absent on a given chain come back null -- which `fees.py` must treat as "not available",
# never as zero: a null read as zero would show a chain's data cost falling to nothing.
TX_FIELDS = [
    TransactionField.HASH,
    TransactionField.BLOCK_NUMBER,
    TransactionField.TRANSACTION_INDEX,
    TransactionField.FROM,
    TransactionField.TO,
    TransactionField.VALUE,
    TransactionField.NONCE,
    TransactionField.STATUS,
    TransactionField.SIGHASH,
    TransactionField.GAS_USED,
    TransactionField.EFFECTIVE_GAS_PRICE,
    TransactionField.CONTRACT_ADDRESS,
    TransactionField.L1_FEE,
    TransactionField.L1_GAS_USED,
    TransactionField.L1_GAS_PRICE,
    TransactionField.L1_FEE_SCALAR,
    TransactionField.L1_BASE_FEE_SCALAR,
    TransactionField.L1_BLOB_BASE_FEE,
    TransactionField.L1_BLOB_BASE_FEE_SCALAR,
    TransactionField.GAS_USED_FOR_L1,
]
BLOCK_FIELDS = [BlockField.NUMBER, BlockField.TIMESTAMP, BlockField.BASE_FEE_PER_GAS]


def bearer_token() -> str:
    """The HyperSync token, from the environment or the gitignored .env."""
    tok = os.environ.get("HYPERSYNC_BEARER_TOKEN")
    if tok:
        return tok
    env = Path(__file__).resolve().parents[2] / ".env"
    if env.exists():
        for line in env.read_text().splitlines():
            line = line.strip()
            if line.startswith("HYPERSYNC_BEARER_TOKEN=") and not line.startswith("#"):
                return line.split("=", 1)[1].strip().strip('"').strip("'")
    raise RuntimeError("HYPERSYNC_BEARER_TOKEN is not set (environment or .env)")


def endpoint_for(chain: str) -> str:
    """Endpoint URL for a chain key. Raises on an unknown chain, by design."""
    try:
        return CHAIN_ENDPOINTS[chain]
    except KeyError:
        raise KeyError(
            f"unknown chain {chain!r}; known: {sorted(CHAIN_ENDPOINTS)}. Refusing to guess an "
            f"endpoint: a wrong network returns real-looking data for the wrong chain."
        ) from None


def make_client(chain: str, token: str | None = None) -> HypersyncClient:
    return HypersyncClient(ClientConfig(
        url=endpoint_for(chain),
        bearer_token=token or bearer_token(),
        proactive_rate_limit_sleep=True,        # self-throttle to the token's rpm cap
    ))


def chunked(items: list[str], size: int = SELECTION_CHUNK):
    """Split a selection list into server-sized pieces."""
    for i in range(0, len(items), size):
        yield items[i:i + size]


def hash_selections(hashes: list[str]) -> list[TransactionSelection]:
    """One selection per chunk of transaction hashes. Selections are ORed together."""
    return [TransactionSelection(hash=list(c)) for c in chunked(hashes)]


def address_selections(addresses: list[str], direction: str) -> list[TransactionSelection]:
    """Selections matching transactions by sender or recipient.

    ``direction`` is "from", "to" or "either". The distinction matters: ``from_`` and ``to`` set
    inside ONE selection are ANDed by the server, so "either" must emit two selections per chunk.
    Passing both in a single selection would silently return only the intersection -- typically
    empty -- and a funder graph built on it would look like a chain with no funders.
    """
    if direction not in {"from", "to", "either"}:
        raise ValueError(f"direction must be 'from', 'to' or 'either', not {direction!r}")
    sels: list[TransactionSelection] = []
    for c in chunked(addresses):
        c = list(c)
        if direction in {"from", "either"}:
            sels.append(TransactionSelection(from_=c))
        if direction in {"to", "either"}:
            sels.append(TransactionSelection(to=c))
    return sels


def contract_creation_selections(addresses: list[str]) -> list[TransactionSelection]:
    """Selections matching the transactions that CREATED the given contract addresses."""
    return [TransactionSelection(contract_address=list(c)) for c in chunked(addresses)]


async def _collect(client: HypersyncClient, selections, fields: FieldSelection,
                   from_block: int, to_block: int, max_rounds: int) -> tuple[list, int]:
    """Loop on next_block until `to_block` is reached. See THE PAGINATION TRAP above."""
    tables, cursor, rounds = [], from_block, 0
    while cursor < to_block:
        q = Query(from_block=cursor, to_block=to_block,
                  transactions=list(selections), field_selection=fields)
        res = await client.collect_arrow(q, StreamConfig())
        rounds += 1
        tx = getattr(res.data, "transactions", None)
        if tx is not None and tx.num_rows:
            tables.append(tx)
        nxt = res.next_block
        if nxt is None or nxt <= cursor:
            raise RuntimeError(
                f"HyperSync made no forward progress at block {cursor} "
                f"(next_block={nxt}); refusing to loop indefinitely")
        cursor = nxt
        if rounds >= max_rounds:
            raise RuntimeError(
                f"exceeded {max_rounds} pagination rounds at block {cursor} of {to_block}; "
                f"a partial result must not be mistaken for a complete one")
    return tables, rounds


def query_transactions(chain: str, selections, from_block: int = 0,
                       to_block: int | None = None, fields: list | None = None,
                       include_blocks: bool = False, max_rounds: int = 100_000,
                       client: HypersyncClient | None = None) -> dict:
    """Run a paginated transaction query and return {"table", "rounds", "to_block"}.

    `table` is a pyarrow Table (possibly zero rows -- but only after the whole range was
    genuinely scanned, which is the point of the pagination loop).
    """
    import pyarrow as pa

    cl = client or make_client(chain)
    if to_block is None:
        to_block = asyncio.run(cl.get_height()) + 1

    fs = FieldSelection(transaction=fields or TX_FIELDS,
                        block=BLOCK_FIELDS if include_blocks else None)
    tables, rounds = asyncio.run(_collect(cl, selections, fs, from_block, to_block, max_rounds))

    if tables:
        table = pa.concat_tables(tables, promote_options="default")
    else:
        table = pa.table({})
    return {"table": table, "rounds": rounds, "to_block": to_block, "chain": chain}


def tip_windows(height: int, fractions: tuple[float, ...] = (
        1 / 4096, 1 / 1024, 1 / 256, 1 / 64, 1 / 16),
        max_fraction: float = 1 / 24) -> list[tuple[int, int]]:
    """Block ranges covering [0, height], ordered from the TIP backwards.

    Geometric near the tip, then UNIFORM at ``max_fraction`` of the chain for the remainder.

    The uniform tail is not decoration; a purely geometric schedule ending in one window over the
    rest of the chain was measured and it is the wrong shape. A capped count wants to disqualify a
    high-activity address as early and as cheaply as possible, and the geometric tip does that for
    addresses that are busy *now*. But the shared funders in this corpus are mostly old accounts, so
    the addresses that survive the tip windows are the ones with long histories, and a final window
    spanning 75% of the chain served **5,136,257 of 5,136,257 rows** in the measurement -- 99.7% of
    the total, entirely defeating the cap. Bounding every window to ``max_fraction`` bounds an
    address's overshoot to roughly the rows it holds in one such window instead of its whole history.

    The cost is round trips: smaller windows mean more of them, so ``max_fraction`` trades latency
    against rows and the right value depends on how dense the corpus is. It is a parameter for that
    reason, not a constant.

    Returns non-overlapping (from_block, to_block) pairs, to_block exclusive, together covering
    [0, height], ordered tip-first.
    """
    if height < 0:
        raise ValueError(f"negative height {height}")
    if not 0 < max_fraction <= 1:
        raise ValueError(f"max_fraction must be in (0, 1], got {max_fraction}")
    top = height + 1
    step = max(1, int(top * max_fraction))
    out: list[tuple[int, int]] = []
    prev = top
    for f in fractions:
        lo = max(0, int(top * (1.0 - f)))
        if lo >= prev:
            continue
        if prev - lo > step:
            break            # the geometric schedule has outgrown the bound; the tail takes over
        out.append((lo, prev))
        prev = lo
        if lo == 0:
            return out
    while prev > 0:
        lo = max(0, prev - step)
        out.append((lo, prev))
        prev = lo
    return out


def outgoing_counts_capped(
    chain: str,
    addresses: list[str],
    cap: int,
    batch: int = 2_000,
    query=None,
    height: int | None = None,
    client=None,
    progress=None,
) -> dict[str, tuple[int, bool]]:
    """Count outgoing transactions per address, but only as far as `cap`.

    Returns ``{address: (count, exact)}``. ``exact=True`` means the address made exactly ``count``
    outgoing transactions over the whole chain. ``exact=False`` means it made MORE than ``cap`` and
    counting stopped -- ``count`` is then a lower bound above the cap, which is all a threshold test
    needs.

    Why capped and batched, rather than one exact scan per address
    -------------------------------------------------------------
    The caller's question is "is this address below the dedicated-funder threshold", never "exactly
    how busy is it". Answering the harder question is what made the probe unaffordable: one
    full-chain scan per address, measured at 0.3-45 s, is 33 days for the 77,602 shared funders on
    one chain pair, and the budget cap that made it fit is what left two of three pairs unprobed and
    published an unmeasured zero. Two changes remove the cost rather than capping the coverage:
    ``address_selections`` already chunks 50,000 addresses into one selection, and an address that
    crosses the cap is dropped from every later round, so the row volume is bounded by roughly
    ``cap`` rows per surviving address instead of by an exchange's lifetime history. One measured
    exchange address returned 8,216,926 rows to answer a question about 50.

    Inputs: `addresses` need not be unique or sorted. `batch` bounds a single response; the binding
    constraint server-side is response size, so a smaller batch is the safety valve if a window
    proves dense. `query` is injected for testing and defaults to `query_transactions`.

    Side effects: network I/O only. `progress(window, remaining, rows)` is called per round if given.

    Failure modes: an unknown chain raises via `endpoint_for`. A negative cap raises. Exceptions from
    the underlying query propagate -- callers that need to record a failure must catch it themselves,
    because swallowing it here would make an RPC error indistinguishable from a low count.

    Complexity: O(windows x batches) round trips; rows bounded by O(cap x |addresses|) plus one
    window's overshoot per disqualified address.
    """
    if cap < 0:
        raise ValueError(f"negative cap {cap}")
    q = query or query_transactions
    uniq = sorted({a.lower() for a in addresses})
    if not uniq:
        return {}
    if height is None:
        cl = client or make_client(chain)
        height = asyncio.run(cl.get_height())
    else:
        cl = client

    counts: dict[str, int] = {a: 0 for a in uniq}
    exact: dict[str, bool] = {a: True for a in uniq}
    remaining = set(uniq)

    for lo, hi in tip_windows(height):
        if not remaining:
            break
        rows_this_window = 0
        for chunk in chunked(sorted(remaining), batch):
            res = q(chain, [TransactionSelection(from_=list(chunk))], from_block=lo,
                    to_block=hi, fields=[TransactionField.FROM], client=cl)
            table = res["table"]
            if table.num_rows:
                rows_this_window += table.num_rows
                col = table.column("from").to_pylist()
                for v in col:
                    a = (("0x" + v.hex()) if isinstance(v, (bytes, bytearray))
                         else str(v).lower())
                    if a in counts:
                        counts[a] += 1
        for a in list(remaining):
            if counts[a] > cap:
                exact[a] = False
                remaining.discard(a)
        if progress:
            progress((lo, hi), len(remaining), rows_this_window)

    return {a: (counts[a], exact[a]) for a in uniq}


def field_coverage(table, fields: list[str]) -> float:
    """Share of rows for which every named field is non-null. 1.0 when `fields` is empty."""
    if not fields:
        return 1.0
    if table.num_rows == 0:
        return 0.0
    ok = table.num_rows
    for f in fields:
        if f not in table.schema.names:
            return 0.0
        col = table.column(f).to_pylist()
        ok = min(ok, sum(1 for x in col if x not in (None, b"", "")))
    return ok / table.num_rows


def query_transactions_verified(chain: str, selections, require_fields: list[str],
                                attempts: int = 4, **kw) -> dict:
    """Repeat a transaction query until the required fields stop coming back null.

    WHY THIS EXISTS -- a measured, reproducible fault
    -------------------------------------------------
    HyperSync intermittently returns the fee fields as NULL for a byte-identical request. Measured
    on Base: the same three transaction hashes over the same block range returned ``l1_fee``
    populated on 11 of 12 attempts and entirely null on the 12th. The fault is all-or-nothing per
    response, not per row, so it is a transport-level fault rather than missing data.

    Accepting the first response would therefore, at random, report a chain's L1 data cost as
    zero -- which is precisely this paper's hypothesis, and so would be believed. Two independent
    runs of the same probe disagreed by a factor of 20,000 on Base's pre-Dencun fee before this
    wrapper existed.

    The rule: take the best-covered of up to `attempts` independent responses, stop early on full
    coverage, and record every attempt's coverage so a persistent zero (genuine absence) is
    distinguishable in the output from a transient one (a fault). This mirrors the endpoint-rotation
    and retry discipline already applied to RPC metadata in ``token_meta``, for the same reason:
    a rate-limited or lossy endpoint is not evidence about the chain.
    """
    if attempts < 1:
        raise ValueError("attempts must be >= 1")
    best, best_cov, covs = None, -1.0, []
    merged = None
    for _ in range(attempts):
        res = query_transactions(chain, selections, **kw)
        cov = field_coverage(res["table"], require_fields)
        covs.append(round(cov, 6))
        if cov > best_cov:
            best, best_cov = res, cov
        # The fault is per-ROW, not per-response: on Base's earliest candidate blocks a single
        # response carried l1_fee on 61%, 74%, 79% and 36% of rows across four identical attempts,
        # with a DIFFERENT subset null each time. Keeping the best whole response would cap coverage
        # at the best single attempt (79%); coalescing row-wise across attempts recovers the union.
        merged = _coalesce_tables(merged, res["table"], require_fields)
        if cov >= 1.0:
            break
        if merged is not None and field_coverage(merged, require_fields) >= 1.0:
            break

    if merged is not None:
        mcov = field_coverage(merged, require_fields)
        if mcov > best_cov:
            best = dict(best)
            best["table"] = merged
            best_cov = mcov
    best["field_coverage"] = round(best_cov, 6)
    best["coverage_by_attempt"] = covs
    best["attempts"] = len(covs)
    best["required_fields"] = list(require_fields)
    return best


def _coalesce_tables(acc, new, fields: list[str]):
    """Row-wise coalesce of two responses to the same query, keyed on transaction hash.

    Both responses hold the same transactions, so the tables are sorted by hash, the hash sequences
    are checked to be identical, and each requested field takes its first non-null value across the
    two. Returns `new` unchanged when there is nothing to merge, and falls back to `acc` if the two
    cannot be aligned -- an unalignable pair means the responses are not comparable and must not be
    silently mixed.
    """
    import pyarrow as pa
    import pyarrow.compute as pc

    if new is None or new.num_rows == 0 or not fields:
        return acc if acc is not None else new
    if acc is None:
        return new.sort_by("hash") if "hash" in new.schema.names else new
    if "hash" not in acc.schema.names or "hash" not in new.schema.names:
        return acc
    a = acc.sort_by("hash")
    b = new.sort_by("hash")
    if a.num_rows != b.num_rows:
        return a
    if a.column("hash").to_pylist() != b.column("hash").to_pylist():
        return a
    cols, names = [], []
    for name in a.schema.names:
        ca = a.column(name)
        if name in fields and name in b.schema.names:
            try:
                ca = pc.coalesce(ca, b.column(name))
            except pa.ArrowNotImplementedError:      # non-coalescible type: keep the accumulator
                pass
        cols.append(ca)
        names.append(name)
    return pa.table(cols, names=names)
