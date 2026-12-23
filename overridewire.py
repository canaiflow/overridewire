"""OverrideWire: local, hash chained packet capture for AI agent steps.

Design rules:
- Payloads are never stored by default. Only a SHA-256 payload hash is kept.
- Every agent step is one packet: tool, declared purpose, actual purpose,
  data class, destination, human decision, override reason.
- Packets form a hash chain. Editing an old packet breaks verification.
- No network calls. No dependencies. Python standard library only.

This is a forensic recording tool, not a compliance certificate.
It records evidence. It does not decide legality.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import threading
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

GENESIS = "0" * 64
DATA_CLASSES = {"public", "internal", "personal", "special", "secret"}
HUMAN_DECISIONS = {"none", "approved", "rejected", "override"}


def _canonical(obj: dict[str, Any]) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def payload_hash(payload: Any) -> str:
    if payload is None:
        return ""
    if isinstance(payload, (bytes, bytearray)):
        raw = bytes(payload)
    elif isinstance(payload, str):
        raw = payload.encode("utf-8")
    else:
        raw = _canonical(payload) if isinstance(payload, dict) else json.dumps(payload, sort_keys=True).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


@dataclass
class Packet:
    seq: int
    ts: str
    agent: str
    kind: str                 # prompt | tool_call | tool_result | human_gate | export
    tool: str = ""
    purpose_declared: str = ""
    purpose_actual: str = ""
    data_class: str = "internal"
    destination: str = "local"   # local | internal | external
    human_decision: str = "none"
    override_reason: str = ""
    payload_sha256: str = ""
    prev_hash: str = GENESIS
    packet_hash: str = ""

    def compute_hash(self) -> str:
        body = asdict(self)
        body.pop("packet_hash", None)
        return hashlib.sha256(_canonical(body)).hexdigest()

    def seal(self) -> "Packet":
        self.packet_hash = self.compute_hash()
        return self


class Recorder:
    """Three line integration:

        rec = Recorder("support-agent", "capture.owire.jsonl")
        rec.record("tool_call", tool="email.send", purpose_declared="ticket.reply",
                   data_class="personal", destination="external",
                   human_decision="approved", payload=body)
    """

    def __init__(self, agent: str, path: str | Path | None = None):
        self.agent = agent
        self.path = Path(path) if path else None
        self._write_lock = threading.Lock()
        self.packets: list[Packet] = []
        if self.path and self.path.exists() and self.path.stat().st_size:
            self.packets = load(self.path)
            ok, msg = verify(self.packets)
            if not ok:
                raise ValueError(f"refusing to extend broken chain: {msg}")

    def record(self, kind: str, *, tool: str = "", purpose_declared: str = "",
               purpose_actual: str = "", data_class: str = "internal",
               destination: str = "local", human_decision: str = "none",
               override_reason: str = "", payload: Any = None,
               ts: str | None = None) -> Packet:
        # One Recorder instance is the sole writer for its packet list and file.
        # Keep sequence allocation, chain head, sealing and append in one section.
        with self._write_lock:
            if data_class not in DATA_CLASSES:
                raise ValueError(f"data_class must be one of {sorted(DATA_CLASSES)}")
            if human_decision not in HUMAN_DECISIONS:
                raise ValueError(f"human_decision must be one of {sorted(HUMAN_DECISIONS)}")
            packet = Packet(
                seq=len(self.packets) + 1,
                ts=ts or datetime.now(timezone.utc).isoformat(),
                agent=self.agent, kind=kind, tool=tool,
                purpose_declared=purpose_declared,
                purpose_actual=purpose_actual or purpose_declared,
                data_class=data_class, destination=destination,
                human_decision=human_decision, override_reason=override_reason,
                payload_sha256=payload_hash(payload),
                prev_hash=self.packets[-1].packet_hash if self.packets else GENESIS,
            ).seal()
            if self.path:
                with self.path.open("a", encoding="utf-8") as fh:
                    fh.write(json.dumps(asdict(packet), ensure_ascii=False) + "\n")
                    fh.flush()
            self.packets.append(packet)
            return packet



def load(path: str | Path) -> list[Packet]:
    packets = []
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line:
            packets.append(Packet(**json.loads(line)))
    return packets


def verify(packets: Iterable[Packet]) -> tuple[bool, str]:
    prev = GENESIS
    for i, p in enumerate(packets, start=1):
        if p.seq != i:
            return False, f"seq gap at packet {i}: found seq {p.seq}"
        if p.prev_hash != prev:
            return False, f"prev_hash mismatch at seq {p.seq}"
        if p.compute_hash() != p.packet_hash:
            return False, f"packet_hash mismatch at seq {p.seq} (tampered or corrupted)"
        prev = p.packet_hash
    return True, f"chain intact, {i if packets else 0} packets" if packets else "empty chain"


# --- Display filter, Wireshark style, deliberately tiny and safe -----------
# Grammar: expr := term (("&&"|"||") term)* ; term := field ("=="|"!=") value
_TERM = re.compile(r'^\s*([a-z_]+)\s*(==|!=)\s*"?([^"\s]+)"?\s*$')
_FIELDS = {"seq", "agent", "kind", "tool", "purpose_declared", "purpose_actual",
           "data_class", "destination", "human_decision"}


def _match_term(packet: Packet, term: str) -> bool:
    m = _TERM.match(term)
    if not m:
        raise ValueError(f"bad filter term: {term!r} (want field == value)")
    name, op, value = m.groups()
    if name not in _FIELDS:
        raise ValueError(f"unknown filter field {name!r}, allowed: {sorted(_FIELDS)}")
    actual = str(getattr(packet, name))
    return actual == value if op == "==" else actual != value


def apply_filter(packets: Iterable[Packet], expr: str) -> list[Packet]:
    if not expr.strip():
        return list(packets)
    # || binds loosest, && next. No parentheses in v0, stated openly.
    result = []
    for p in packets:
        if any(all(_match_term(p, t) for t in group.split("&&")) for group in expr.split("||")):
            result.append(p)
    return result


# --- Detectors: evidence flags, not legal verdicts -------------------------
def detect(packets: Iterable[Packet]) -> list[dict[str, Any]]:
    findings = []
    for p in packets:
        if p.purpose_declared and p.purpose_actual != p.purpose_declared:
            findings.append({"seq": p.seq, "rule": "purpose_drift", "gdpr": "Art. 5(1)(b)",
                             "detail": f"declared {p.purpose_declared!r}, actual {p.purpose_actual!r}"})
        if p.data_class in {"personal", "special"} and p.destination == "external" and p.human_decision == "none":
            findings.append({"seq": p.seq, "rule": "personal_data_external_without_gate", "gdpr": "Art. 5, 25, 32",
                             "detail": f"{p.data_class} data via {p.tool or p.kind} to external destination, no human gate"})
        if p.human_decision == "override" and not p.override_reason.strip():
            findings.append({"seq": p.seq, "rule": "override_without_reason", "gdpr": "Art. 5(2) accountability",
                             "detail": "human override recorded without a reason"})
        if p.data_class == "special" and p.destination == "external":
            findings.append({"seq": p.seq, "rule": "special_category_external", "gdpr": "Art. 9, 35",
                             "detail": "special category data left to an external destination, DSFA evidence needed"})
    return findings


def ropa_summary(packets: list[Packet]) -> dict[str, Any]:
    """Counts a DSB can paste into a ROPA draft. Counts only, no payloads."""
    def count(key):
        out: dict[str, int] = {}
        for p in packets:
            v = getattr(p, key) or "(empty)"
            out[v] = out.get(v, 0) + 1
        return dict(sorted(out.items()))
    return {"packets": len(packets), "purposes_declared": count("purpose_declared"),
            "data_classes": count("data_class"), "destinations": count("destination"),
            "tools": count("tool"), "human_decisions": count("human_decision"),
            "findings": detect(packets)}


def demo_packets() -> list[Packet]:
    rec = Recorder("demo-agent")
    base = "2026-12-14T23:00:0{}+00:00"
    rec.record("prompt", purpose_declared="ticket.reply", data_class="personal", ts=base.format(0),
               payload="synthetic demo prompt, not a real person")
    rec.record("tool_call", tool="crm.lookup", purpose_declared="ticket.reply",
               data_class="personal", destination="internal", ts=base.format(1), payload={"id": "synthetic-1"})
    rec.record("tool_call", tool="email.send", purpose_declared="ticket.reply",
               purpose_actual="marketing.cross_sell", data_class="personal",
               destination="external", ts=base.format(2), payload="synthetic demo mail")
    rec.record("human_gate", tool="email.send", purpose_declared="ticket.reply",
               data_class="personal", destination="external",
               human_decision="override", ts=base.format(3))
    rec.record("export", tool="report.export", purpose_declared="audit.evidence",
               data_class="internal", destination="local",
               human_decision="approved", ts=base.format(4))
    return rec.packets


def _print_packets(packets: list[Packet]) -> None:
    for p in packets:
        print(f"{p.seq:>3}  {p.ts}  {p.kind:<11} {p.tool or '-':<16} "
              f"{p.data_class:<8} {p.destination:<8} human={p.human_decision:<8} "
              f"purpose={p.purpose_actual or '-'}  #{p.packet_hash[:12]}")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="overridewire", description="Local hash chained packet capture for AI agent steps.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    d = sub.add_parser("demo", help="write a synthetic demo capture")
    d.add_argument("path")
    for name in ("verify", "report"):
        s = sub.add_parser(name); s.add_argument("path")
    f = sub.add_parser("filter", help='e.g. human_decision == override')
    f.add_argument("path"); f.add_argument("expr")
    args = ap.parse_args(argv)

    if args.cmd == "demo":
        packets = demo_packets()
        Path(args.path).write_text("".join(json.dumps(asdict(p)) + "\n" for p in packets), encoding="utf-8")
        _print_packets(packets)
        print(f"\nwrote {args.path}")
        return 0
    packets = load(args.path)
    if args.cmd == "verify":
        ok, msg = verify(packets)
        print(("OK  " if ok else "FAIL  ") + msg)
        return 0 if ok else 1
    if args.cmd == "filter":
        _print_packets(apply_filter(packets, args.expr))
        return 0
    if args.cmd == "report":
        print(json.dumps(ropa_summary(packets), indent=2, ensure_ascii=False))
        return 0
    return 2


if __name__ == "__main__":
    sys.exit(main())
