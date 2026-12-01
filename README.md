# proc-sniffer

**Which packets belong to a particular Windows process when some of its socket events are missing?** `proc-sniffer` joins IPv4 and IPv6 packets from Windows Packet Monitor (`pktmon`) with process IDs from Kernel-Network event tracing (ETW). It exports candidate packets, counts the evidence supporting them, and includes a reproducible study of when that attribution fails.

[Research report](research/RESULTS.md) · [Per-seed results](research/reference.json) · [中文使用指南](USAGE.md)

## Reproduce the study

From the repository root with Python 3.12, run the following commands. The benchmark generates its own labeled packets and socket events and runs the same filter used by the CLI. It requires no administrator access or live capture.

```sh
python -m pip install -r research/requirements.txt
python -m research.attribution_eval --seed 41 --runs 5 --pairs 16 --json reproduced.json
```

### What changes when two processes contact the same server?

In this synthetic condition, 160 packets belong to the target and 160 to a background process. Each socket ownership event has a 50% chance of being available to the filter. Each target source port is also sampled independently with 50% probability. The three selectors see the same workload.

| Selector | Target packets retained | Background packets retained | Precision | Recall |
| --- | ---: | ---: | ---: | ---: |
| Sampled ports | 88 / 160 | 0 / 160 | 100% | 55% |
| Inclusive (default) | 160 / 160 | 70 / 160 | 69.57% | 100% |
| Exact-only | 82 / 160 | 0 / 160 | 100% | 51.25% |

Strict filtering removed 70 background packets at the cost of 78 target packets. The sampled-port baseline also avoided false positives here because every process used distinct source ports. When both processes reused the same protocol, addresses and ports, the baseline admitted as many background packets as target packets. The full study compares three topologies and three levels of event availability across five seeds. [Method, denominators and all conditions](research/RESULTS.md)

### Why a full tuple match can still be wrong

Two local processes sent one UDP datagram each, in sequence, using the same source port and receiver. We observed the reuse on both IPv4 and IPv6 loopback. We then replayed their socket records through the filter. With both ownership records present, `exact-only` rejected both datagrams. When we deliberately omitted the second owner's record, it kept both and attributed the background datagram to the target.

```sh
python -m research.loopback_reuse --family 4
python -m research.loopback_reuse --family 6
```

The datagram exchange and sender PIDs in this check are real. The replay constructs packet headers and ETW-format records from the socket observations. An `exact` match describes the owners **observed for a tuple over the capture interval**. Missing ownership events prevent a universal guarantee of zero false positives and zero missed packets. The experiment measures this failure mode under controlled conditions; live Windows event-loss rates remain unmeasured. [Loopback experiment](research/loopback_reuse.py)

## Capture a local process

Use an administrator PowerShell on Windows with `pktmon` and `tracerpt` available. The example captures L3/L4 traffic for a running process named `chrome` for 30 seconds. Trigger the activity of interest during that interval.

```powershell
python -m pip install -r requirements.txt
python proc_sniffer.py chrome 30 l3 --l3-policy exact-only
```

Choose `inclusive` to retain weak candidates as well. If ETW yields no usable records, the inclusive policy uses sampled ports and the strict policy yields an empty filtered PCAP. The policy applies during L3/L4 export. The original capture can contain other processes' traffic.

| Evidence in the export | Observation |
| --- | --- |
| `exact` | Protocol and both endpoints match. All observed compatible owners are target PIDs. |
| `tuple_only` | Both endpoints match, but the protocol is unknown or ownership is shared. |
| `endpoint_only` | A local endpoint matches a target observation. |
| `peer_only` | Only a peer address matches. Other processes can contact the same peer. |
| `port_sample` | A packet port appears in the target's sampled port set. |

The default export directory is `~/proc_sniffer_caps/exports/<app_name>/`. Set `PROC_SNIFFER_WORKDIR` to change the capture root.

| Output | How to read it |
| --- | --- |
| `filtered.pcap` | Packet records retained by the selected L3/L4 policy. |
| `requests.json` and `index.md` | Directional connection counts and attribution evidence. The JSON field `l3_filter` accounts for input, retained, unmatched and policy-excluded records. |
| `streams/index.json` | TCP gaps, conflicts and truncation, plus UDP datagram file mappings. Missing TCP bytes are zero-filled in the binary export and listed in `gaps`. |
| `http_traffic.jsonl` | Optional L7 HTTP request/response records. The target must use the local proxy. HTTPS inspection also requires the target to trust its CA. |

Live L3/L4 capture uses network adapters as observation points. Loopback traffic can be absent, multiple adapters can record copies, and the circular ETL can overwrite older records. A zero retained count therefore means that no captured record met the active rule. Use the tool on local software you own or are authorized to analyze. [Capture options and limitations](USAGE.md)

## MCP and validation

Run `python server.py` to serve the same capture and export operations over MCP stdio. The tools are `list_monitorable_apps`, `start_capture`, `stop_capture` and `export_last`. For an L3/L4 session, `stop_capture` identifies the raw capture. Use the `pcap` path from `export_last` for the filtered result.

With the full project dependencies installed, run the regression suite from the repository root:

```sh
python -m unittest discover -s tests -q
```

The Windows CI workflow runs the suite and compares all **135 per-seed confusion matrices** against the checked-in reference. [Workflow](.github/workflows/attribution.yml) · [MIT license](LICENSE)
