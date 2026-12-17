import importlib.util
import json
import struct
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

TOOLS = Path(__file__).parent / ".." / "tools"
sys.path.insert(0, str(TOOLS))
spec = importlib.util.spec_from_file_location("sg", TOOLS / "shape_gate.py")
sg = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sg)

PDATA, UNWIND = 0x800, 0x900

# push rbx; sub rsp,0x20; mov rax,rcx; mov rax,[rcx+0x10]; test rax,rax; jz +5
HEAD = bytes.fromhex("53 4883EC20 4889C8 488B4110 4885C0 7405")
# The same code with other registers and offsets, as a later build compiles it.
HEAD_REGALLOC = bytes.fromhex("57 4883EC30 4889D0 488B4218 4885C0 7405")
# The split-off body: mov eax,1; add rsp,0x20; pop rbx; ret
TAIL = bytes.fromhex("B801000000 4883C420 5B C3")
# An unrelated function: xor; nop; cmp; setz; movzx; imul; shl; lea; ret
OTHER = bytes.fromhex("31C0 0F1F00 4839D1 0F94C0 0FB6C0 6BC003 48C1E104 488D0408 C3")


class Img:
    """Flat image stub: rva == file offset, .pdata at PDATA."""

    def __init__(self, records, code):
        self.buf = bytearray(0x1000)
        for rva, data in code.items():
            self.buf[rva:rva + len(data)] = data
        for i, (begin, end, unwind, parent) in enumerate(records):
            struct.pack_into("<III", self.buf, PDATA + 12 * i, begin, end, unwind)
            if parent is None:
                self.buf[unwind:unwind + 4] = bytes([0x01, 0, 0, 0])
            else:  # UNW_FLAG_CHAININFO, no codes, then the parent record
                self.buf[unwind:unwind + 4] = bytes([0x21, 0, 0, 0])
                struct.pack_into("<III", self.buf, unwind + 4, *parent)
        self.exc_rva, self.exc_sz = PDATA, 12 * len(records)

    def rva2off(self, rva):
        return rva if 0 <= rva < len(self.buf) else None


def split_function(head=HEAD):
    """F at 0x100 with its body in a chained fragment at 0x200; G at 0x300."""
    f = (0x100, 0x100 + len(head), UNWIND)
    return Img(
        [(*f, None),
         (0x200, 0x200 + len(TAIL), UNWIND + 0x10, f),
         (0x300, 0x300 + len(OTHER), UNWIND + 0x30, None)],
        {0x100: head, 0x200: TAIL, 0x300: OTHER})


def toml(entries):
    return "".join(f'[0x{i:08X}]\nname = "{n}"\nrva = "0x{r:X}"\n\n'
                   for i, (n, r) in enumerate(entries.items()))


class ShapeGate(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())

    def run_check(self, img, entries, baseline, accept=()):
        path = self.tmp / "abc.toml"
        path.write_text(toml(entries), encoding="utf-8")
        with mock.patch.object(sg, "Image", lambda _: img):
            return sg.check(Path("x.dll"), path, baseline, set(accept))

    def baseline_of(self, img, rva):
        return {"sha": "0" * 64, "rva": hex(rva), "shape": sg.shape(img, sg.Pdata(img), rva)}

    def test_entry_problem(self):
        pd = sg.Pdata(split_function())
        self.assertIsNone(pd.entry_problem(0x100))
        self.assertIn("inside the function at 0x100", pd.entry_problem(0x101))
        self.assertIn("chained fragment of the function at 0x100", pd.entry_problem(0x200))
        self.assertIsNone(pd.entry_problem(0x600))  # leaf: no record to check

    def test_shape_follows_chained_fragments(self):
        img = split_function()
        shape = sg.shape(img, sg.Pdata(img), 0x100)
        self.assertEqual(shape[0], "push R")
        self.assertEqual(shape[-1], "ret")
        self.assertIn("mov R, N", shape)

    def test_register_allocation_does_not_count(self):
        a, b = split_function(), split_function(HEAD_REGALLOC)
        self.assertEqual(sg.shape(a, sg.Pdata(a), 0x100), sg.shape(b, sg.Pdata(b), 0x100))

    def test_same_function_passes(self):
        img = split_function()
        failures, shapes = self.run_check(
            split_function(HEAD_REGALLOC), {"F": 0x100}, {"F": self.baseline_of(img, 0x100)})
        self.assertEqual(failures, [])
        self.assertIn("F", shapes)

    def test_other_function_fails(self):
        img = split_function()
        failures, _ = self.run_check(img, {"F": 0x300}, {"F": self.baseline_of(img, 0x100)})
        self.assertEqual(len(failures), 1)
        self.assertIn("F: 0x300 resembles", failures[0])

    def test_accept_lets_a_rewrite_through(self):
        img = split_function()
        failures, _ = self.run_check(img, {"F": 0x300}, {"F": self.baseline_of(img, 0x100)},
                                     accept={"F"})
        self.assertEqual(failures, [])

    def test_fragment_fails_even_when_accepted(self):
        img = split_function()
        failures, _ = self.run_check(img, {"F": 0x200}, {}, accept={"F"})
        self.assertEqual(len(failures), 1)
        self.assertIn("not a function entry", failures[0])

    def test_new_name_passes(self):
        failures, _ = self.run_check(split_function(), {"New": 0x300}, {})
        self.assertEqual(failures, [])

    def test_record_writes_baseline_only_when_clean(self):
        img = split_function()
        base = self.tmp / "shapes.json"
        base.write_text(json.dumps({"F": self.baseline_of(img, 0x100)}), encoding="utf-8")
        tpath = self.tmp / ("f" * 64 + ".toml")
        args = ["record", "--dll", "x.dll", "--toml", str(tpath), "--baseline", str(base)]
        with mock.patch.object(sg, "Image", lambda _: img):
            tpath.write_text(toml({"F": 0x300}), encoding="utf-8")
            self.assertEqual(sg.main(args), 1)
            self.assertEqual(json.loads(base.read_text())["F"]["rva"], "0x100")
            self.assertEqual(sg.main(args + ["--accept", "F"]), 0)
        recorded = json.loads(base.read_text())["F"]
        self.assertEqual((recorded["sha"], recorded["rva"]), ("f" * 64, "0x300"))


if __name__ == "__main__":
    unittest.main()
