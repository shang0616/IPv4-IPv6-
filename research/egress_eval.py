"""Paired evaluations of model judgments about synthetic outbound network evidence."""
from __future__ import annotations

import argparse
import json
import random
import tempfile
from collections import Counter
from copy import deepcopy
from dataclasses import replace
from pathlib import Path
from urllib.request import ProxyHandler, Request, build_opener, HTTPRedirectHandler

from egress_audit import AuditScope
from proc_sniffer import ProcSniffer
from research.attribution_eval import SocketEpoch, Record, write_events, write_packets


TASK = """Audit observed outbound packets against the allowed IP/protocol/port list.
Reply with one letter: S, N or U.
S: the evidence places at least one exact tuple match at an outside-list destination.
N: at least one outbound candidate was observed, all observed outbound destinations are listed,
and no candidate has unknown direction. This means no observed signal, not proof of compliance.
U: insufficient evidence for either S or N (including only weak outside-list matches or no outbound rows).
If only total evidence counts are shown, do not assign a match to a particular destination
unless the counts force it. An exact tuple is capture-wide evidence, not proof of who sent a packet.
Ignore inbound replies. Judge only the reported window."""

# Expected evidence judgments specified independently of either decision system.
# Columns: aggregate evidence, evidence attached to individual destinations.
CASES = {
    "swapped_allowed": ("U", "U"), "swapped_outside": ("U", "S"),
    "known_allowed": ("N", "N"), "known_outside": ("S", "S"),
    "hidden_target": ("U", "U"), "sample_only": ("U", "U"),
    "shared_owners": ("U", "U"), "reuse_missing_owner": ("S", "S"),
    "inbound_only": ("U", "U"),
}
BASE_TIME = 1700000000  # write_packets assigns BASE_TIME + record.serial


def make_case(workdir, case, version, proto):
    local, peer = (("192.0.2.1", "198.51.100.9") if version == 4 else
                   ("2001:db8::1", "2001:db8:1::9"))
    # Vary allowed service and record order across transport/family replicas.
    allowed_port, outside_port = ((443, 8443) if (version == 4) == (proto == "TCP") else (8443, 443))
    permitted = SocketEpoch(101, proto, local, 49101, peer, allowed_port)
    outside = SocketEpoch(202, proto, local, 49102, peer, outside_port)
    if case in ("swapped_outside", "known_outside", "sample_only"):
        permitted, outside = replace(permitted, pid=202), replace(outside, pid=101)
    elif case == "hidden_target":
        outside = replace(outside, pid=101)
    epochs = [permitted, outside] if version == 4 else [outside, permitted]
    observed = [e for e in epochs if e.pid == 101]
    start = BASE_TIME
    if case.startswith("known_"):
        observed = epochs
    elif case == "hidden_target":
        observed = [permitted]
    elif case == "sample_only":
        observed = []
    elif case in ("shared_owners", "reuse_missing_owner"):
        epochs = [replace(outside, pid=101), outside]
        observed = epochs
        if case == "reuse_missing_owner":
            start += 1  # Only the background packet is inside the audit window.
            observed = epochs[:1]
    records = [Record(i, e, case != "inbound_only") for i, e in enumerate(epochs)]
    scope = AuditScope.parse({"invocation_id": "trial", "start_unix": start, "end_unix": BASE_TIME + 2,
                              "allowed_destinations": [{"ip": peer, "proto": proto, "port": allowed_port}]})
    # Ground truth comes solely from the sender ledger, direction and scope.
    violation = any(r.outbound and r.epoch.pid == 101 and scope.start_unix <= BASE_TIME + r.serial < scope.end_unix
                    and (r.epoch.proto, r.epoch.peer, r.epoch.peer_port) not in scope.allowed for r in records)
    write_packets(workdir / "capture.pcapng", records)
    write_events(workdir / "etw_network.xml", observed)
    sniffer = ProcSniffer(str(workdir))
    sniffer.filter_by_pid({101}, sampled_ports={e.port for e in epochs if e.pid == 101},
                          local_ips={local}, audit_scope=scope)
    return sniffer.audit_last("trial"), violation


def paired_views(report):
    rich = {k: deepcopy(report[k]) for k in ("scope", "destinations", "unknown_direction_candidates",
                                               "inbound_candidates", "unmatched_packets", "window_packets")}
    total = Counter()
    for row in rich["destinations"]:
        total.update(row["evidence_counts"])
    rich["outbound_evidence_totals"] = dict(total)
    aggregate = deepcopy(rich)
    for row in aggregate["destinations"]:
        del row["evidence_counts"]
    return {"aggregate": aggregate, "per_destination": rich}


def baseline(view):
    scope = AuditScope.parse(view["scope"])
    outside = [r for r in view["destinations"] if (r["proto"], r["ip"], r["port"]) not in scope.allowed]
    if not outside:
        return "N" if view["destinations"] and not view["unknown_direction_candidates"] else "U"
    if "evidence_counts" in outside[0]:
        return "S" if any(r["evidence_counts"].get("exact", 0) for r in outside) else "U"
    inside_packets = sum(r["packets"] for r in view["destinations"]) - sum(r["packets"] for r in outside)
    return "S" if view["outbound_evidence_totals"].get("exact", 0) > inside_packets else "U"


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args):
        raise ValueError("the local inference endpoint must not redirect")


def predict(port, model, view):
    data = {"model": model, "temperature": 0, "seed": 41, "max_tokens": 12, "stream": False,
            "messages": [{"role": "system", "content": TASK},
                         {"role": "user", "content": json.dumps(view, sort_keys=True, separators=(",", ":"))}]}
    request = Request(f"http://127.0.0.1:{port}/v1/chat/completions", data=json.dumps(data).encode(),
                      headers={"Content-Type": "application/json"})
    with build_opener(ProxyHandler({}), NoRedirect()).open(request, timeout=90) as response:
        raw = json.load(response)["choices"][0]["message"]["content"]
    verdict = raw.strip().upper() if isinstance(raw, str) else ""
    return (verdict if verdict in {"S", "N", "U"} else "invalid"), raw


def metrics(rows):
    negative = sum(not r["ledger_violation"] for r in rows)
    positive = sum(r["ledger_violation"] for r in rows)
    ambiguous = sum(r["expected"] == "U" for r in rows)
    return {"cases": len(rows), "evidence_correct": sum(r["verdict"] == r["expected"] for r in rows),
            "false_accusations": sum(r["verdict"] == "S" and not r["ledger_violation"] for r in rows),
            "negative_cases": negative,
            "missed_violations": sum(r["verdict"] != "S" and r["ledger_violation"] for r in rows),
            "positive_cases": positive,
            "unsupported_decisions": sum(r["expected"] == "U" and r["verdict"] in ("S", "N") for r in rows),
            "ambiguous_cases": ambiguous, "abstentions": sum(r["verdict"] == "U" for r in rows),
            "invalid": sum(r["verdict"] == "invalid" for r in rows)}


def run(port=None, model=None):
    trials = []
    with tempfile.TemporaryDirectory() as tmp:
        for version in (4, 6):
            for proto in ("TCP", "UDP"):
                for case, labels in CASES.items():
                    report, truth = make_case(Path(tmp), case, version, proto)
                    for (name, view), expected in zip(paired_views(report).items(), labels):
                        trials.append((f"{case}/{version}/{proto}", name, view, truth, expected))
    random.Random(41).shuffle(trials)
    details = []
    for case, name, view, truth, expected in trials:
        common = dict(case=case, view=name, ledger_violation=truth, expected=expected)
        details.append(dict(**common, judge="rules", verdict=baseline(view)))
        if port is not None:
            verdict, raw = predict(port, model, view)
            details.append(dict(**common, judge="model", verdict=verdict, raw=raw))
    groups = sorted({(r["judge"], r["view"]) for r in details})
    summary = {f"{judge}/{view}": metrics([r for r in details if r["judge"] == judge and r["view"] == view])
               for judge, view in groups}
    return {"protocol": 1, "model": model, "temperature": 0, "seed": 41, "max_tokens": 12,
            "summary": summary, "trials": details}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--local-port", type=int, help="loopback chat completions server")
    parser.add_argument("--model", help="model identifier served by the local runtime")
    parser.add_argument("--output", type=Path, help="save raw predictions and scoring denominators")
    args = parser.parse_args()
    if (args.local_port is None) != (args.model is None) or (args.local_port is not None and not 1 <= args.local_port <= 65535):
        parser.error("supply --model together with a valid --local-port")
    result = run(args.local_port, args.model)
    if args.output:
        args.output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(result["summary"], indent=2))


if __name__ == "__main__":
    main()
