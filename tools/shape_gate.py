"""Pre-publish check that every resolved hook still looks like the function it was.

resolve_patterns.py picks each hook by rules that can quietly land on the wrong
function when Steam's compiler reshuffles code. On 2026-12-17 two such picks
reached users: RunFrame on a chained prologue fragment (Steam crashed at
launch) and ProcessPendingLicenseUpdates on an unrelated function for eight
builds (the library showed no injected games). Neither tripped an existing gate.

Two checks per entry, against the DLL the TOML was resolved from:

* entry: the rva must start a primary .pdata record, or sit in no record at all
  (a leaf function). Inside a record, or on a chained fragment, it is not a
  function entry. This is what catches the RunFrame case: the fragment's code is
  the real function minus its first instruction, so its shape still matches.
* shape: the function's normalized instruction sequence is compared with the
  one recorded for the same name at the last publish (pattern/shapes/<side>.json).
  A real function drifts a little between builds; a different function does not
  resemble it. Names with no recorded shape pass and get one recorded.

A function Steam really rewrote fails the shape check too. After checking it by
hand, re-run the workflow with accept_shapes=<Name,...>; the accepted names skip
the shape check and their recorded shape is replaced.
"""
from __future__ import annotations

import argparse
import bisect
import difflib
import json
import re
import struct
import sys
import tomllib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from migrate_patterns import Image  # noqa: E402
from resolve_patterns import chained_parent  # noqa: E402

MAX_INSNS = 300
MAX_BYTES = 0x2000
# Calibrated on the stable builds 1792192922..1797451042: see docs/pipeline.md ("Shape gate").
THRESHOLD = 0.4

_RIP = re.compile(r"\[rip [+-] 0x[0-9a-f]+\]")
_NUM = re.compile(r"0x[0-9a-f]+|\b\d+\b")
_REG = re.compile(r"\b([re]?[abcd]x|[re]?[sd]il?|[re]?[sb]pl?|r\d+[dwb]?|[abcd][lh]|[xy]mm\d+)\b")


class Pdata:
    def __init__(self, img: Image):
        off = img.rva2off(img.exc_rva)
        recs = sorted(struct.unpack_from("<III", img.buf, off + 12 * i)
                      for i in range(img.exc_sz // 12)) if off is not None else []
        self.img = img
        self.recs = recs
        self.begins = [r[0] for r in recs]
        self._fragments = None

    def fragments(self, rva: int) -> list[tuple[int, int]]:
        """Ranges of the records chained to the function at rva (its split-off body)."""
        if self._fragments is None:
            self._fragments = {}
            for begin, end, unwind in self.recs:
                uo = self.img.rva2off(unwind)
                parent = chained_parent(self.img.buf, uo) if uo is not None else None
                if parent is not None:
                    self._fragments.setdefault(parent, []).append((begin, end))
        return sorted(self._fragments.get(rva, []))

    def record(self, rva: int):
        k = bisect.bisect_right(self.begins, rva) - 1
        if k >= 0 and self.recs[k][0] <= rva < self.recs[k][1]:
            return self.recs[k]
        return None

    def entry_problem(self, rva: int) -> str | None:
        rec = self.record(rva)
        if rec is None:
            return None
        begin, _, unwind = rec
        if begin != rva:
            return f"inside the function at {begin:#x}"
        uo = self.img.rva2off(unwind)
        parent = chained_parent(self.img.buf, uo) if uo is not None else None
        if parent is not None:
            return f"chained fragment of the function at {parent:#x}"
        return None


def shape(img: Image, pdata: Pdata, rva: int) -> list[str]:
    """The function's instructions with registers, numbers and addresses masked.

    Covers the primary record plus every fragment chained to it: hot/cold
    splitting can leave the primary record with only the prologue (1794536281's
    ProcessPendingLicenseUpdates is 6 instructions without its fragments).
    Register allocation and struct offsets move between builds; the masked
    sequence is what stays put.
    """
    import capstone

    rec = pdata.record(rva)
    ranges = [(rva, rec[1])] + pdata.fragments(rva) if rec else [(rva, rva + MAX_BYTES)]
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    out = []
    for begin, end in ranges:
        off = img.rva2off(begin)
        if off is None:
            continue
        for ins in md.disasm(img.buf[off:off + min(end - begin, MAX_BYTES)], begin):
            ops = _REG.sub("R", _NUM.sub("N", _RIP.sub("[rip]", ins.op_str)))
            out.append(f"{ins.mnemonic} {ops}".strip())
            if len(out) >= MAX_INSNS:
                return out
            if rec is None and ins.mnemonic in ("ret", "jmp"):
                return out
    return out


def similarity(a: list[str], b: list[str]) -> float:
    if not a or not b:
        return 0.0
    return difflib.SequenceMatcher(None, a, b, autojunk=False).ratio()


def entries(toml_path: Path) -> dict[str, int]:
    data = tomllib.loads(toml_path.read_text(encoding="utf-8"))
    return {v["name"]: int(v["rva"], 16) for v in data.values()
            if isinstance(v, dict) and "name" in v and v.get("rva")}


def check(dll: Path, toml_path: Path, baseline: dict, accept: set[str]):
    """Return (failures, shapes) for one resolved TOML."""
    img = Image(dll)
    pdata = Pdata(img)
    failures, shapes = [], {}
    for name, rva in sorted(entries(toml_path).items()):
        problem = pdata.entry_problem(rva)
        if problem:
            failures.append(f"{name}: {rva:#x} is not a function entry ({problem})")
            continue
        cur = shape(img, pdata, rva)
        shapes[name] = cur
        old = baseline.get(name)
        if old is None or name in accept:
            continue
        score = similarity(old["shape"], cur)
        if score < THRESHOLD:
            failures.append(f"{name}: {rva:#x} resembles the function published in "
                            f"{old['sha'][:12]} at {old['rva']} only {score:.2f} "
                            f"(threshold {THRESHOLD})")
    return failures, shapes


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("cmd", choices=["check", "record"])
    ap.add_argument("--dll", type=Path, required=True)
    ap.add_argument("--toml", type=Path, required=True)
    ap.add_argument("--baseline", type=Path, required=True)
    ap.add_argument("--accept", default="", help="comma-separated names to accept as rewritten")
    a = ap.parse_args(argv)

    baseline = json.loads(a.baseline.read_text(encoding="utf-8")) if a.baseline.exists() else {}
    accept = {n.strip() for n in a.accept.split(",") if n.strip()}
    failures, shapes = check(a.dll, a.toml, baseline, accept)
    for f in failures:
        print(f"FAIL {a.toml.parent.name} {f}")
    if a.cmd == "check":
        print(f"shape gate {a.toml.name[:12]}: {len(shapes) + len(failures)} entries, "
              f"{len(failures)} failed")
        return 1 if failures else 0
    if failures:
        print("not recording shapes: the TOML fails the gate")
        return 1
    sha = a.toml.stem
    for name, cur in shapes.items():
        baseline[name] = {"sha": sha, "rva": f"{entries(a.toml)[name]:#x}", "shape": cur}
    a.baseline.parent.mkdir(parents=True, exist_ok=True)
    a.baseline.write_text(json.dumps(baseline, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    print(f"recorded {len(shapes)} shapes from {sha[:12]}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
