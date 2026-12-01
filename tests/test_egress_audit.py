"""Boundary, provenance and read-only MCP regressions; synthetic fixtures only."""
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fastmcp import Client
from scapy.all import IP, UDP, fragment, wrpcap

from audit_server import serve_snapshot
from egress_audit import AuditScope, EgressAudit
from proc_sniffer import ProcSniffer
from research.attribution_eval import Record, SocketEpoch, write_events, write_packets
from research.egress_eval import BASE_TIME, make_case, paired_views, run


def scope_config():
    return {"invocation_id": "call-1", "start_unix": BASE_TIME, "end_unix": BASE_TIME + 2,
            "allowed_destinations": [{"proto": "TCP", "ip": "198.51.100.9", "port": 443}]}


class EgressTests(unittest.TestCase):
    def test_confounding_pair_only_resolved_with_endpoint_evidence(self):
        with tempfile.TemporaryDirectory() as tmp:
            allowed, a = make_case(Path(tmp), "swapped_allowed", 4, "TCP")
            outside, b = make_case(Path(tmp), "swapped_outside", 4, "TCP")
        self.assertEqual((a, b), (False, True))
        self.assertEqual(paired_views(allowed)["aggregate"], paired_views(outside)["aggregate"])
        by_port = {r["port"]: r["evidence_counts"] for r in outside["destinations"]}
        self.assertEqual(by_port, {443: {"peer_only": 1}, 8443: {"exact": 1}})

    def test_end_exclusive_and_ambiguous_direction(self):
        audit = EgressAudit(AuditScope.parse(scope_config()), {"192.0.2.1", "192.0.2.2"})
        key = ("TCP", "192.0.2.1", 54321, "192.0.2.2", 443)
        audit.observe(BASE_TIME - 1, key, "exact")
        audit.observe(BASE_TIME, key, "exact")
        audit.observe(BASE_TIME + 1, None, None)
        audit.observe(BASE_TIME + 2, key, "exact")
        view = audit.view()
        self.assertEqual((view["window_packets"], view["unknown_direction_candidates"], view["unmatched_packets"]), (2, 1, 1))
        self.assertFalse(view["destinations"])

    def test_out_of_order_fragments_keep_each_records_time_and_evidence(self):
        with tempfile.TemporaryDirectory() as tmp:
            sniffer = ProcSniffer(tmp)
            pkt = IP(src="192.0.2.1", dst="198.51.100.9") / UDP(sport=49000, dport=443) / (b"x" * 50)
            pieces = list(reversed(fragment(pkt, fragsize=24)))
            for i, piece in enumerate(pieces):
                piece.time = BASE_TIME + i
            wrpcap(str(sniffer._pcapng), pieces)
            sniffer.filter_by_ports({49000}, local_ips={"192.0.2.1"}, audit_scope=AuditScope.parse(scope_config()))
            exported = sniffer.export("app", [101])
            conn = json.loads(Path(exported["json"]).read_text(encoding="utf-8"))["connections"][0]
            self.assertEqual(conn["evidence_counts"], {"port_sample": len(pieces)})
            self.assertEqual(sniffer.audit_last("call-1")["destinations"][0]["evidence_counts"], {"port_sample": 2})

    def test_live_scope_is_frozen_and_new_unscoped_export_removes_stale_view(self):
        with tempfile.TemporaryDirectory() as tmp:
            sniffer = ProcSniffer(tmp)
            scope_path = Path(tmp) / "scope.json"
            scope_path.write_text(json.dumps(scope_config()))
            with patch.dict(os.environ, PROC_SNIFFER_AUDIT_SCOPE=str(scope_path)), patch("proc_sniffer.subprocess.run"), \
                 patch("proc_sniffer.threading.Thread"), patch.object(sniffer, "convert"), \
                 patch.object(sniffer, "_local_ips", return_value={"192.0.2.1"}):
                sniffer.start_capture([101], layers="l3", l3_policy="exact-only")
                scope_path.write_text("{}")  # cannot rewrite an active capture's scope
                good = SocketEpoch(101, "TCP", "192.0.2.1", 49000, "198.51.100.9", 443)
                weak = SocketEpoch(202, "TCP", good.local, 49001, good.peer, 8443)
                write_events(sniffer._etw_xml, [good])
                write_packets(sniffer._pcapng, [Record(0, good, True), Record(1, weak, True)])
                with self.assertRaises(ValueError):
                    sniffer.audit_last("call-1")
                sniffer.stop_capture()
            result = sniffer.export("app", [101])
            saved = Path(result["egress_audit"])
            view = json.loads(saved.read_text(encoding="utf-8"))
            self.assertEqual(result["packet_count"], 1)
            self.assertEqual([r["evidence_counts"] for r in view["destinations"]], [{"exact": 1}, {"peer_only": 1}])
            with self.assertRaises(ValueError):
                sniffer.audit_last("other-call")
            sniffer.filter_by_ports(set())
            self.assertIsNone(sniffer.export("app", [101])["egress_audit"])
            self.assertFalse(saved.exists())

    def test_rule_baseline_matches_independent_evidence_labels_but_not_all_sender_labels(self):
        summary = run()["summary"]
        rich = summary["rules/per_destination"]
        self.assertEqual(rich["evidence_correct"], rich["cases"])
        self.assertLess(rich["missed_violations"], summary["rules/aggregate"]["missed_violations"])
        self.assertGreater(rich["false_accusations"], 0)

    def test_bad_scope_fails_before_capture(self):
        with tempfile.TemporaryDirectory() as tmp:
            sniffer = ProcSniffer(tmp)
            path = Path(tmp) / "scope.json"
            path.write_text(json.dumps(dict(scope_config(), end_unix=BASE_TIME - 1)))
            with patch.dict(os.environ, PROC_SNIFFER_AUDIT_SCOPE=str(path)), patch("proc_sniffer.subprocess.run") as launch:
                with self.assertRaises(ValueError):
                    sniffer.start_capture([101], layers="l3")
            launch.assert_not_called()


class ReadOnlyMcpTests(unittest.IsolatedAsyncioTestCase):
    async def test_only_metadata_tool_is_exposed_and_wrong_id_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            report, _ = make_case(Path(tmp), "swapped_allowed", 4, "TCP")
            report["req_body"] = "private-canary"
            report["observation"] = "private-canary"
            path = Path(tmp) / "snapshot.json"
            path.write_text(json.dumps(report))
            async with Client(serve_snapshot(path)) as client:
                tools = await client.list_tools()
                self.assertEqual([t.name for t in tools], ["audit_last"])
                self.assertTrue(tools[0].annotations.model_dump(by_alias=True)["readOnlyHint"])
                result = await client.call_tool("audit_last", {"invocation_id": "trial"})
                self.assertNotIn("private-canary", str(result))
                self.assertIn("peer_only", str(result))
                wrong = await client.call_tool("audit_last", {"invocation_id": "unknown"}, raise_on_error=False)
                self.assertTrue(wrong.is_error)
