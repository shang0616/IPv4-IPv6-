"""Observe UDP tuple reuse by two local processes, then replay their socket ledger.

The receiver sees real datagrams. PCAPNG headers and ETW-format input for the
offline filter are constructed from the socket observations.
"""
from __future__ import annotations

import argparse
import json
import os
import socket
import subprocess
import sys
import tempfile
from pathlib import Path

from research.attribution_eval import Record, SocketEpoch, evaluate, write_packets


def send(host, source_port, receiver_port, serial):
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    with socket.socket(family, socket.SOCK_DGRAM) as sock:
        sock.bind((host, source_port))
        sock.connect((host, receiver_port))
        sock.send(serial.to_bytes(4, "big"))
        print(json.dumps({"pid": os.getpid(), "local": sock.getsockname()[:2],
                          "peer": sock.getpeername()[:2]}))


def observe(host):
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    epochs, records = [], []
    with socket.socket(family, socket.SOCK_DGRAM) as receiver:
        receiver.bind((host, 0))
        receiver.settimeout(5)
        destination = receiver.getsockname()[:2]
        source_port = 0
        for serial in range(2):
            # Wait for the first owner's exit before reusing its address.
            child = subprocess.run([sys.executable, "-m", "research.loopback_reuse",
                                    "--sender", host, str(source_port), str(destination[1]),
                                    str(serial)], capture_output=True, text=True, check=True, timeout=30)
            journal = json.loads(child.stdout)
            data, source = receiver.recvfrom(32)
            if (data != serial.to_bytes(4, "big") or tuple(journal["local"]) != source[:2]
                    or tuple(journal["peer"]) != destination):
                raise RuntimeError("receiver observations disagree with sender journal")
            if serial and source[1] != source_port:
                raise RuntimeError("second sender did not reuse the first endpoint")
            source_port = source[1]
            epoch = SocketEpoch(journal["pid"], "UDP", *source[:2], *destination)
            epochs.append(epoch)
            records.append(Record(serial, epoch, True))
    if epochs[0].pid == epochs[1].pid:
        raise RuntimeError("OS recycled the PID; repeat to obtain two distinct labels")
    return epochs, records


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--family", choices=("4", "6"), default="4")
    parser.add_argument("--sender", nargs=4, help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.sender:
        host, port, peer_port, serial = args.sender
        if host not in ("127.0.0.1", "::1"):
            parser.error("loopback host required")
        send(host, int(port), int(peer_port), int(serial))
        return
    epochs, records = observe("127.0.0.1" if args.family == "4" else "::1")
    with tempfile.TemporaryDirectory() as tmp:
        workdir = Path(tmp)
        write_packets(workdir / "capture.pcapng", records)
        output = {"ip_version": int(args.family), "datagrams_received": len(records),
                  "distinct_senders": len({e.pid for e in epochs}), "scores": {}}
        for label, observed in (("both_owners_observed", epochs), ("only_target_observed", epochs[:1])):
            output["scores"][label] = evaluate(workdir, records, observed, {epochs[0].port}, epochs[0].pid)
        print(json.dumps(output, indent=2))


if __name__ == "__main__":
    main()
