"""Check the scoring convention and the paired tuple-reuse counterexample."""
import tempfile
import unittest
from pathlib import Path

from research.attribution_eval import Record, SocketEpoch, evaluate, write_packets


class AttributionEvalTests(unittest.TestCase):
    def test_omitting_competing_owner_changes_abstention_to_false_positive(self):
        first = SocketEpoch(11, "UDP", "2001:db8::1", 55555, "2001:db8::2", 443)
        next_owner = SocketEpoch(12, "UDP", first.local, first.port, first.peer, first.peer_port)
        records = [Record(7, first, True), Record(2, next_owner, False)]
        with tempfile.TemporaryDirectory() as directory:
            workdir = Path(directory)
            write_packets(workdir / "capture.pcapng", records)
            full = evaluate(workdir, records, [first, next_owner], set(), first.pid)
            partial = evaluate(workdir, records, [first], set(), first.pid)
        self.assertEqual(full["exact-only"], dict(tp=0, fp=0, fn=1, tn=1))
        self.assertEqual(partial["exact-only"], dict(tp=1, fp=1, fn=0, tn=0))
