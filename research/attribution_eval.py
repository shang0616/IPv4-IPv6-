"""Paired, offline evaluation of the production Windows attribution filter.

Run from the repository root with python -m research.attribution_eval.
"""
from __future__ import annotations

import argparse
import json
import random
import tempfile
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from xml.etree import ElementTree as ET

from proc_sniffer import ETW_PROVIDER, ProcSniffer
from scapy.all import Ether, IP, IPv6, PcapNgWriter, PcapReader, TCP, UDP


@dataclass(frozen=True)
class SocketEpoch:
    pid: int
    proto: str
    local: str
    port: int
    peer: str
    peer_port: int


@dataclass(frozen=True)
class Record:
    serial: int
    epoch: SocketEpoch
    outbound: bool


def workload(topology: str, seed: int, pairs: int):
    ordering = random.Random(seed)
    epochs, records = [], []
    for i in range(pairs):
        ipv6 = bool(i % 2)
        proto = ("TCP", "UDP")[(i // 2) % 2]
        local = "2001:db8::1" if ipv6 else "192.0.2.1"
        owners = [101, 202]
        ordering.shuffle(owners)
        for phase, owner in enumerate(owners):
            slot = 2 * i + phase
            peer_id = {"distinct": slot + 1, "shared-peer": 1, "reused-tuple": i + 1}[topology]
            peer = f"2001:db8:1::{peer_id:x}" if ipv6 else f"198.51.100.{peer_id}"
            port = 40000 + (i if topology == "reused-tuple" else slot)
            epoch = SocketEpoch(owner, proto, local, port, peer, 443)
            epochs.append(epoch)
            for outbound in (True, False):
                records.append(Record(len(records), epoch, outbound))
    return epochs, records


def write_packets(path: Path, records):
    with PcapNgWriter(str(path)) as writer:
        for record in records:
            e = record.epoch
            src, sport, dst, dport = e.local, e.port, e.peer, e.peer_port
            if not record.outbound:
                src, sport, dst, dport = dst, dport, src, sport
            ip = IPv6 if ":" in src else IP
            l4 = TCP if e.proto == "TCP" else UDP
            frame = (Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
                     / ip(src=src, dst=dst) / l4(sport=sport, dport=dport)
                     / record.serial.to_bytes(4, "big"))
            frame.time = 1700000000 + record.serial
            writer.write(frame)


def write_events(path: Path, observed):
    ns = "{http://schemas.microsoft.com/win/2004/08/events/event}"
    root = ET.Element("Events")
    for e in observed:
        event = ET.SubElement(root, ns + "Event")
        system = ET.SubElement(event, ns + "System")
        ET.SubElement(system, ns + "Provider", Name=ETW_PROVIDER)
        event_id = {("TCP", False): 10, ("TCP", True): 26,
                    ("UDP", False): 42, ("UDP", True): 58}[e.proto, ":" in e.local]
        ET.SubElement(system, ns + "EventID").text = str(event_id)
        data = ET.SubElement(event, ns + "EventData")
        for name, value in (("PID", e.pid), ("saddr", e.local), ("sport", e.port),
                            ("daddr", e.peer), ("dport", e.peer_port)):
            ET.SubElement(data, ns + "Data", Name=name).text = str(value)
    ET.ElementTree(root).write(path, encoding="utf-8", xml_declaration=True)


def score(path, records, target):
    """Use opaque record IDs to score the output PCAP against the sender ledger."""
    truth = {r.serial: r.epoch.pid == target for r in records}
    with PcapReader(str(path)) as reader:
        kept = []
        for packet in reader:
            segment = packet[TCP] if TCP in packet else packet[UDP]
            kept.append(int.from_bytes(bytes(segment.payload), "big"))
    selected = set(kept)
    if len(selected) != len(kept) or not selected <= truth.keys():
        raise ValueError("unexpected or duplicated record identifier in output")
    positives = {key for key, is_target in truth.items() if is_target}
    return dict(tp=len(selected & positives), fp=len(selected - positives),
                fn=len(positives - selected), tn=len(truth.keys() - positives - selected))


def evaluate(workdir, records, observed, sampled_ports, target):
    write_events(workdir / "etw_network.xml", observed)
    local_ips = {r.epoch.local for r in records}
    sniffer = ProcSniffer(str(workdir))
    result = {}
    for policy in ("ports", "inclusive", "exact-only"):
        if policy == "ports":
            path = sniffer.filter_by_ports(sampled_ports)
        else:
            path = sniffer.filter_by_pid({target}, local_ips=local_ips,
                                         sampled_ports=sampled_ports, l3_policy=policy)
        result[policy] = score(path, records, target)
    return result


def run(seeds, pairs):
    rows = []
    with tempfile.TemporaryDirectory() as directory:
        workdir = Path(directory)
        for seed in seeds:
            for topology in ("distinct", "shared-peer", "reused-tuple"):
                epochs, records = workload(topology, seed, pairs)
                write_packets(workdir / "capture.pcapng", records)
                # Paired masks: same owners and missing epochs for each topology.
                events_rng = random.Random(2 * seed + 10000)
                ports_rng = random.Random(2 * seed + 10001)
                ranks = [events_rng.random() for _ in epochs]
                ports = {e.port for e in epochs if e.pid == 101 and ports_rng.random() < 0.5}
                for keep in (1.0, 0.5, 0.0):
                    observed = [e for e, value in zip(epochs, ranks) if value < keep]
                    rows.append(dict(seed=seed, topology=topology, etw_keep=keep,
                                     observed_epochs=len(observed), sampled_ports=len(ports),
                                     scores=evaluate(workdir, records, observed, ports, 101)))
    return rows


def report(rows):
    pooled = {}
    for row in rows:
        for policy, scores in row["scores"].items():
            key = (row["topology"], row["etw_keep"], policy)
            pooled.setdefault(key, Counter()).update(scores)
    print("topology       ETW keep  policy        TP   FP   FN   TN  precision  recall")
    for (topology, keep, policy), c in pooled.items():
        tp, fp, fn, tn = (c[k] for k in ("tp", "fp", "fn", "tn"))
        precision = f"{tp / (tp + fp):.1%}" if tp + fp else "n/a"
        print(f"{topology:<14} {keep:>7.0%}  {policy:<10} {tp:4} {fp:4} {fn:4} {tn:4}"
              f"  {precision:>9}  {tp / (tp + fn):.1%}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seed", type=int, default=41, help="first of consecutive run seeds")
    parser.add_argument("--runs", type=int, default=5)
    parser.add_argument("--pairs", type=int, default=16)
    parser.add_argument("--json", type=Path, help="write per-seed confusion matrices")
    args = parser.parse_args()
    if args.runs < 1 or not 1 <= args.pairs <= 120:
        parser.error("runs must be positive and pairs must be in [1, 120]")
    rows = run(range(args.seed, args.seed + args.runs), args.pairs)
    report(rows)
    if args.json:
        args.json.write_text(json.dumps({"schema": 1, "pairs_per_run": args.pairs,
                                         "runs": rows}, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
