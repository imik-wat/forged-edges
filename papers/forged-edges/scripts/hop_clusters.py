#!/usr/bin/env python3
"""Clusters of common control reported to the Hop airdrop and accepted by the Hop team: a reference
set for E13 that does not come from the attribution (design `docs/EXPERIMENT_REFERENCE.md`,
section 6.1).

Source
------
The issues of the public repository `hop-protocol/hop-airdrop` with the label "Valid Report", any
state, through the GitHub REST API (`/repos/{repo}/issues?labels=...&state=all&per_page=100`,
every page; pull requests are dropped). Each report lists addresses that the reporter attributes to
one controller. The repository carries no licence that allows redistribution, so the snapshot stays
in `data/labels/hop/snapshot.json`, which the release does not ship; `SOURCE.json` beside it records
the query, the time of the fetch, the number of issues and the SHA-256 of the snapshot.

Parsing (fixed in the design)
-----------------------------
Only the section that starts with a heading line containing "Related Addresses" (a line that
begins with '#', case ignored) and ends at the next heading line. Addresses: '0x' and 40
hexadecimal characters with no hexadecimal character on either side, lower-cased, deduplicated
within a report. A report without that section, or with fewer than two addresses in it,
contributes no cluster and is counted. Reports that share an address are joined (union-find).

Input data are untrusted: the API answer is parsed as JSON only, bodies are treated as text, and
nothing in them is executed or followed.

Usage: `python -I scripts/hop_clusters.py fetch` (network) or `... parse` (offline, prints counts).
Failure modes: an HTTP error or a page that is not a JSON list (RuntimeError); a snapshot whose
digest differs from SOURCE.json (HopError).
Dependencies: standard library only.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import time
import urllib.parse
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO_NAME = "hop-protocol/hop-airdrop"
LABEL = "Valid Report"
API = "https://api.github.com"
USER_AGENT = "research-client"
PER_PAGE, MAX_PAGES, PAUSE_S = 100, 20, 1.0
DIR = HERE.parent / "data" / "labels" / "hop"
SNAPSHOT, SOURCE = DIR / "snapshot.json", DIR / "SOURCE.json"
ADDRESS_RE = re.compile(r"(?<![0-9a-fA-F])0x[0-9a-fA-F]{40}(?![0-9a-fA-F])")
SECTION = "related addresses"


class HopError(RuntimeError):
    """The snapshot does not match its record."""


def page_url(page) -> str:
    q = urllib.parse.urlencode({"labels": LABEL, "state": "all", "per_page": PER_PAGE, "page": page})
    return f"{API}/repos/{REPO_NAME}/issues?{q}"


def get_json(url: str, opener=urllib.request.urlopen):
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT,
                                               "Accept": "application/vnd.github+json"})
    with opener(req, timeout=60) as resp:
        if resp.status != 200:
            raise RuntimeError(f"{url}: HTTP {resp.status}")
        return json.loads(resp.read().decode("utf-8"))


def fetch(get=get_json, pause: float = PAUSE_S) -> list[dict]:
    """Every issue with the label, in the order of the issue number."""
    out = []
    for page in range(1, MAX_PAGES + 1):
        items = get(page_url(page))
        if not isinstance(items, list):
            raise RuntimeError(f"page {page} is not a list")
        for it in items:
            if "pull_request" in it:
                continue
            out.append({"number": int(it["number"]), "title": str(it.get("title") or ""),
                        "state": str(it.get("state") or ""),
                        "updated_at": str(it.get("updated_at") or ""),
                        "labels": sorted(str(x.get("name")) for x in it.get("labels") or []),
                        "body": str(it.get("body") or "")})
        if len(items) < PER_PAGE:
            break
        time.sleep(pause)
    else:
        raise RuntimeError(f"more than {MAX_PAGES} pages")
    return sorted(out, key=lambda x: x["number"])


def section_addresses(body: str) -> list[str] | None:
    """Addresses of the "Related Addresses" section, or None if the body has no such section."""
    lines = body.replace("\r", "").split("\n")
    start = None
    for i, line in enumerate(lines):
        s = line.strip()
        if s.startswith("#") and SECTION in s.lower():
            start = i + 1
            break
    if start is None:
        return None
    found: list[str] = []
    for line in lines[start:]:
        if line.strip().startswith("#"):
            break
        found += [a.lower() for a in ADDRESS_RE.findall(line)]
    return list(dict.fromkeys(found))


def clusters(issues: list[dict]) -> tuple[dict[str, int], dict]:
    """(address -> cluster id, counts). Cluster ids are the smallest issue number of the joined
    reports."""
    parent: dict[str, str] = {}

    def find(x):
        parent.setdefault(x, x)
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x
    first_issue: dict[str, int] = {}
    issues_of: dict[str, set] = {}
    counts = {"issues": len(issues), "without_the_section": 0, "with_fewer_than_two_addresses": 0,
              "reports_used": 0}
    for it in issues:
        addrs = section_addresses(it["body"])
        if addrs is None:
            counts["without_the_section"] += 1
            continue
        if len(addrs) < 2:
            counts["with_fewer_than_two_addresses"] += 1
            continue
        counts["reports_used"] += 1
        for a in addrs:
            first_issue[a] = min(first_issue.get(a, it["number"]), it["number"])
            issues_of.setdefault(a, set()).add(it["number"])
            parent[find(a)] = find(addrs[0])
    groups: dict[str, list[str]] = {}
    for a in first_issue:
        groups.setdefault(find(a), []).append(a)
    cid = {}
    for members in groups.values():
        k = min(first_issue[a] for a in members)
        for a in members:
            cid[a] = k
    sizes = sorted((len(v) for v in groups.values()), reverse=True)
    counts |= {"addresses": len(cid), "clusters": len(groups),
               "largest_cluster": sizes[0] if sizes else 0,
               "clusters_joined_from_several_reports": sum(
                   1 for v in groups.values() if len(set().union(*(issues_of[a] for a in v))) > 1)}
    return cid, counts


def write(issues: list[dict], directory: Path = DIR) -> dict:
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    text = json.dumps(issues, indent=1, sort_keys=True) + "\n"
    (directory / SNAPSHOT.name).write_text(text)
    src = {"source": f"GitHub issues of {REPO_NAME} with the label '{LABEL}', any state",
           "query": page_url("<n>"),
           "fetched_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
           "issues": len(issues), "snapshot": SNAPSHOT.name,
           "snapshot_sha256": hashlib.sha256(text.encode()).hexdigest(),
           "licence": "none stated by the repository; the snapshot is not redistributed",
           "parsing": "section 'Related Addresses' only; reports sharing an address are joined"}
    (directory / SOURCE.name).write_text(json.dumps(src, indent=2) + "\n")
    return src


def load(directory: Path = DIR) -> tuple[list[dict], dict]:
    directory = Path(directory)
    src = json.loads((directory / SOURCE.name).read_text())
    text = (directory / SNAPSHOT.name).read_text()
    if hashlib.sha256(text.encode()).hexdigest() != src["snapshot_sha256"]:
        raise HopError("the snapshot differs from SOURCE.json")
    return json.loads(text), src


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("action", choices=["fetch", "parse"])
    ap.add_argument("--dir", default=str(DIR))
    a = ap.parse_args(argv)
    if a.action == "fetch":
        src = write(fetch(), Path(a.dir))
        print(f"{src['issues']} issues, sha256 {src['snapshot_sha256'][:16]}")
    issues, _ = load(Path(a.dir))
    _, counts = clusters(issues)
    print(json.dumps(counts))
    return 0


if __name__ == "__main__":
    sys.exit(main())
