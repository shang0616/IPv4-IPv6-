# How much does endpoint evidence tell us about a packet's owner?

A packet trace identifies endpoints. A Windows socket event can identify a process. Joining these observations over an entire capture gives a tempting inference: if every observed event for a tuple belongs to process A, a packet with that tuple belongs to A. This study measures the cost of that inference when observations go missing.

**Hypothesis.** Requiring exclusive, protocol-specific evidence for both endpoints should remove false positives caused by unrelated clients of a shared server. It should also miss target packets whose events are absent. If two processes reuse an identical tuple and the competing owner's event is missing, both owners' packets present the same evidence to the filter.

## Paired experiment

Each run begins with a ledger of 16 pairs of socket epochs. An epoch is a period assigned to one owner. Each pair contains one epoch per PID, in seeded random order. Each epoch produces one outbound and one inbound record. Across the pairs, IPv4/TCP, IPv4/UDP, IPv6/TCP and IPv6/UDP occur equally often.

We vary two factors. In the **distinct** condition, each epoch has a distinct peer and source port. In **shared-peer**, all epochs of each address family use the same peer, with distinct source ports. In **reused-tuple**, both owners in a pair use identical transport protocols and endpoints in sequence. We then retain one ownership event per epoch with probability 1, 0.5 or 0. Independently, we expose each target epoch's source port to the port sampler with probability 0.5. These probabilities are experimental inputs. The generator does not estimate Windows event loss or polling behavior.

We write PCAPNG and ETW-format XML to a temporary directory, supply recorded local addresses and port samples, and call the production filter. Three selectors see the same input: sampled ports alone, the default inclusive policy, and exact-only. Ground truth stays in the ledger. The scorer reads opaque IDs from the output PCAP and joins them back to the ledger. The filter sees transport endpoints and ignores the IDs. All three selectors share the same missing-event mask for a given run.

Precision is the fraction of retained records owned by the target, TP/(TP+FP). Recall is the fraction of target records retained, TP/(TP+FN). A rejected target counts as a miss even if rejection is the appropriate response to ambiguity. Precision is undefined when the filter retains nothing.

## Results

Seeds 41–45 give 160 target and 160 background records **per condition**. The table pools counts across those seeds. Each condition replays the same owners and packet directions, so replayed records are paired observations.

| Topology | Event retention probability | Selector | Target retained | Background retained | Precision | Recall |
|---|---:|---|---:|---:|---:|---:|
| Distinct | 100% | Inclusive / exact-only | 160 | 0 | 100% | 100% |
| Distinct | 50% | Inclusive / exact-only | 82 | 0 | 100% | 51.25% |
| Shared peer | 50% | Sampled ports | 88 | 0 | 100% | 55% |
| Shared peer | 50% | Inclusive | 160 | 70 | 69.57% | 100% |
| Shared peer | 50% | Exact-only | 82 | 0 | 100% | 51.25% |
| Reused tuple | 100% | Inclusive | 160 | 160 | 50% | 100% |
| Reused tuple | 100% | Exact-only | 0 | 0 | Undefined | 0% |
| Reused tuple | 50% | Inclusive | 82 | 82 | 50% | 51.25% |
| Reused tuple | 50% | Exact-only | 38 | 38 | 50% | 23.75% |
| Shared peer | 0% | Exact-only | 0 | 0 | Undefined | 0% |

In the shared-peer condition with partial evidence, strict filtering removed 70 background records at a cost of 78 target records. Across individual seeds, the default policy admitted 8–22 background records out of 32. The strict policy recovered 14–22 target records out of 32. The port baseline also avoided false positives in this condition because source ports were unique. In the reuse condition that same baseline admitted 88 background records along with its 88 target records. The [reference JSON](reference.json) contains all 135 per-seed confusion matrices, including the zero-event fallback.

## A locally observable counterexample

Two child processes send one datagram each to a receiver on the same machine. The first binds an ephemeral port and exits. The second binds that same port and connects to the same receiver. Each child logs its PID and socket endpoints. The receiver checks the source, destination and record ID against those logs. This exercises real UDP port reuse without requiring capture privileges.

On Windows we observed two datagrams from distinct PIDs on the same tuple on both IPv4 and IPv6 loopback. We then constructed packet headers and ETW-format records from the observations and ran the production filter twice. With both ownership records present, exact-only retained neither datagram. With the second owner's record deliberately omitted, it retained both, producing one true and one false positive. Actual kernel ETW loss and packet capture were outside this check.

The difference has a practical consequence for an MCP consumer. An export containing zero strict matches supports the claim “zero records met this evidence rule.” An export containing an exact match supports a statement about observed tuple owners. Attributing an individual packet across tuple reuse requires independent information about ownership during that packet's lifetime.

## Reproduce

Run from the repository root. The offline study requires only Scapy and psutil. A reference run on Windows with CPython 3.12.10 and a second run on CPython 3.14.9 produced identical per-seed counts.

```sh
python -m pip install -r research/requirements.txt
python -m research.attribution_eval --seed 41 --runs 5 --pairs 16 --json reproduced.json
python -c "import json; from pathlib import Path; assert json.loads(Path('reproduced.json').read_text()) == json.loads(Path('research/reference.json').read_text())"
python -m research.loopback_reuse --family 4
python -m research.loopback_reuse --family 6
```

To probe sensitivity to the chosen random masks, change the first seed and number of runs. The synthetic 50:50 class balance directly affects precision. Packets within an epoch share ownership and missingness, and five seeds describe variability under this generator only. Applying these numbers to user traffic would require independently labeled Windows captures across process mixes and event-loss regimes. Measuring downstream agent interpretation would require a separate model evaluation.
