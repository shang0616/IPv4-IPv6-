"""Serve a single operator-selected metadata snapshot to a model over MCP stdio."""
import argparse
import json
from pathlib import Path
from typing import Literal

from fastmcp import FastMCP
from pydantic import BaseModel, ConfigDict, Field, IPvAnyAddress

from egress_audit import AuditScope


class Destination(BaseModel):
    model_config = ConfigDict(extra="forbid")
    proto: Literal["TCP", "UDP"]
    ip: IPvAnyAddress
    port: int = Field(ge=0, le=65535)
    first_unix: float = Field(allow_inf_nan=False)
    last_unix: float = Field(allow_inf_nan=False)
    packets: int = Field(ge=1)
    evidence_counts: dict[Literal["exact", "tuple_only", "endpoint_only", "peer_only", "port_sample"], int]


def serve_snapshot(path: Path):
    data = json.loads(path.read_text(encoding="utf-8"))
    if data.get("schema_version") != 1:
        raise ValueError("unsupported audit snapshot version")
    scope = AuditScope.parse(data["scope"])
    view = {"schema_version": 1, "scope": scope.public(), "destinations": [
        Destination.model_validate(row).model_dump(mode="json") for row in data["destinations"]]}
    for name in ("window_packets", "unmatched_packets", "inbound_candidates", "unknown_direction_candidates"):
        if type(data[name]) is not int or data[name] < 0:
            raise ValueError("invalid audit counter")
        view[name] = data[name]
    for row in view["destinations"]:
        counts = row["evidence_counts"]
        if (not scope.start_unix <= row["first_unix"] <= row["last_unix"] < scope.end_unix
                or min(counts.values(), default=0) < 0 or sum(counts.values()) != row["packets"]):
            raise ValueError("invalid destination evidence")
    total = (view["inbound_candidates"] + view["unknown_direction_candidates"] + view["unmatched_packets"]
             + sum(r["packets"] for r in view["destinations"]))
    if total != view["window_packets"]:
        raise ValueError("inconsistent snapshot counters")
    mcp = FastMCP("proc-sniffer-audit")

    @mcp.tool(annotations={"readOnlyHint": True})
    def audit_last(invocation_id: str) -> dict:
        """Read pre-filter outbound evidence. PID and time do not prove call causality or complete coverage."""
        if scope.invocation_id != invocation_id:
            raise ValueError("unknown invocation ID")
        return view

    return mcp


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("snapshot", type=Path, help="path to an exported egress_audit.json")
    serve_snapshot(parser.parse_args().snapshot).run()
