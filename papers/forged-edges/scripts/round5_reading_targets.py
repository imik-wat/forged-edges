"""E16 part 5 (c): the code units to read against the checklist (docs/EXPERIMENT_ROUND5_CHECKS.md
section 7 (c), section 9 change 3).

Purpose: from the three results of record `results/e16_registry_<chain>_<window>.json`, list each
distinct code unit to read: the implementation found in an EIP-1967 or zos slot; for a beacon
proxy, the address that the beacon's `implementation()` returns at the same block (change 3: part
(a) reads the beacon slot only, and the code behind a beacon is that of the beacon's
implementation); the token itself when no slot is set. Units are keyed by (chain, address) and list
the tokens they serve.

Network: one `eth_call` of `implementation()` (selector 0x5c60da1b) per distinct beacon, at the last
block of the window, through `round5_checks.ask` and the endpoints of record. A beacon that gives no
20-byte address raises.

Output: `results/e16_reading_targets.json`. Usage: round5_reading_targets.py
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))
import round5_checks as r5  # noqa: E402

WINDOWS = {"arbitrum-one": "w0-491701806", "optimism": "w0-155265270", "base": "w0-49743280"}
BLOCKSCOUT = {"arbitrum-one": "https://arbitrum.blockscout.com",
              "optimism": "https://optimism.blockscout.com",
              "base": "https://base.blockscout.com"}
IMPLEMENTATION_SELECTOR = "0x5c60da1b"


class TargetError(RuntimeError):
    pass


def word_to_address(word: str) -> str:
    """The address in the low 20 bytes of a 32-byte word whose 12 high bytes are zero. Pure."""
    h = (word or "").lower().removeprefix("0x")
    if len(h) != 64 or any(c not in "0123456789abcdef" for c in h) or h[:24] != "0" * 24:
        raise TargetError(f"not an address word: {word!r}")
    a = "0x" + h[24:]
    if int(a, 16) == 0:
        raise TargetError("zero address")
    return a


def units(chain: str, result: dict, beacon_impl: dict[str, str]) -> list[dict]:
    """The code units of one chain's registry result. Pure."""
    out: dict[str, dict] = {}
    for token, s in sorted(result["slots"]["contracts"].items()):
        if s.get("eip1967_implementation"):
            addr, via = s["eip1967_implementation"], "eip1967"
        elif s.get("zos_implementation"):
            addr, via = s["zos_implementation"], "zos"
        elif s.get("eip1967_beacon"):
            addr, via = beacon_impl[s["eip1967_beacon"]], "beacon " + s["eip1967_beacon"]
        else:
            addr, via = token, "not a proxy"
        u = out.setdefault(addr, {"chain": chain, "address": addr, "tokens": [], "via": [],
                                  "blockscout": BLOCKSCOUT[chain]})
        u["tokens"].append(token)
        u["via"].append(via)
    return [out[a] for a in sorted(out)]


def summary(result: dict) -> dict:
    """Per chain: tokens, proxies by kind, and upgrade events over the window (Upgraded and
    BeaconUpgraded count as upgrades, including any emitted at deployment). Pure."""
    c = result["slots"]["contracts"]
    up = result["upgrades"]["by_contract"]
    if set(up) != set(c):
        raise TargetError("slots and upgrade logs cover different tokens")

    def n(token, ev):
        return up[token][ev]["count"]
    kinds = {"eip1967": 0, "zos": 0, "beacon": 0, "not_a_proxy": 0}
    for s in c.values():
        k = ("eip1967" if s.get("eip1967_implementation") else "zos" if s.get("zos_implementation")
             else "beacon" if s.get("eip1967_beacon") else "not_a_proxy")
        kinds[k] += 1
    upgraded = [tk for tk in c if n(tk, "Upgraded(address)") + n(tk, "BeaconUpgraded(address)")]
    return {"tokens": len(c), "kinds": kinds, "proxies": len(c) - kinds["not_a_proxy"],
            "tokens_with_upgrade_events": len(upgraded),
            "upgrade_events": sum(n(tk, "Upgraded(address)") + n(tk, "BeaconUpgraded(address)")
                                  for tk in c),
            "admin_changed_events": sum(n(tk, "AdminChanged(address,address)") for tk in c)}


def main(argv=None) -> int:
    import account_status as acct
    targets, beacons_read, summaries = [], {}, {}
    for chain, w in WINDOWS.items():
        res = json.loads((ROOT / "results" / f"e16_registry_{chain}_{w}.json").read_text())
        if res.get("run_status") != "of record" or res.get("chain") != chain:
            raise TargetError(f"{chain}: registry result is not of record")
        block = res["slots"]["block"]
        beacons = sorted({s["eip1967_beacon"] for s in res["slots"]["contracts"].values()
                          if s.get("eip1967_beacon") and not s.get("eip1967_implementation")
                          and not s.get("zos_implementation")})
        calls = [{"jsonrpc": "2.0", "id": b, "method": "eth_call",
                  "params": [{"to": b, "data": IMPLEMENTATION_SELECTOR}, hex(block)]}
                 for b in beacons]
        got = r5.ask(calls, r5.ENDPOINTS[chain], acct._default_call) if calls else {}
        impl = {}
        for b in beacons:
            if b not in got:
                raise TargetError(f"{chain}: beacon {b} gave no answer")
            impl[b] = word_to_address(got[b])
        beacons_read[chain] = {"block": block, "implementation_of_beacon": impl}
        targets += units(chain, res, impl)
        summaries[chain] = summary(res)
    out = {"design": "docs/EXPERIMENT_ROUND5_CHECKS.md", "beacons": beacons_read,
           "summary": summaries,
           "units": targets, "count": len(targets)}
    (ROOT / "results" / "e16_reading_targets.json").write_text(json.dumps(out, indent=1) + "\n")
    print(len(targets), "code units")
    return 0


if __name__ == "__main__":
    sys.exit(main())
