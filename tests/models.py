"""Member 2: Magan Jama: Data structures: Organisation, Event (transaction) and Block.
(Blockchain core): block / event layout and (de)serialisation.
"""
from __future__ import annotations

import os
import time
from dataclasses import dataclass, field, asdict
from typing import Any, Dict, List, Optional

from .crypto import KeyPair, hash_obj, merkle_root, verify_signature

# Roles in the export-vehicle consortium (see proposal section 2)
ROLES = [
    "REGISTRY",      # provincial vehicle registry
    "SELLER",        # dealer / exporter
    "LENDER",        # banks, credit unions, finance companies
    "POLICE",        # stolen-vehicle reports
    "INSPECTOR",     # certified inspection station
    "CUSTOMS_CA",    # export customs (Canada)
    "FORWARDER",     # freight forwarder / shipping line
    "PORT",          # destination port authority
    "CUSTOMS_DEST",  # import customs (destination country)
    "BUYER",         # overseas buyer
    "INSURER",       # observer: reads the ledger to price risk
]

EVENT_TYPES = [
    "REGISTER", "TRANSFER", "LIEN_ADD", "LIEN_RELEASE", "STOLEN_REPORT",
    "STOLEN_CLEAR", "INSPECTION", "EXPORT_LISTING", "EXPORT_CLEARANCE",
    "LOADED", "ARRIVED", "IMPORT_CLEARED", "DELIVERED",
]


@dataclass
class Org:
    org_id: str
    name: str
    role: str
    public_key: str
    validator: bool = False

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class Event:
    """A signed statement made by one organisation about one VIN."""
    vin: str
    type: str
    data: Dict[str, Any]
    org_id: str
    timestamp: int
    nonce: str
    event_id: str = ""
    signature: str = ""

    def unsigned(self) -> dict:
        return {"vin": self.vin, "type": self.type, "data": self.data,
                "org_id": self.org_id, "timestamp": self.timestamp, "nonce": self.nonce}

    def compute_id(self) -> str:
        return hash_obj(self.unsigned())

    def sign(self, kp: KeyPair) -> "Event":
        self.event_id = self.compute_id()
        self.signature = kp.sign(self.event_id)
        return self

    def signature_ok(self, public_key: str) -> bool:
        return self.event_id == self.compute_id() and verify_signature(
            public_key, self.event_id, self.signature)

    def to_dict(self) -> dict:
        return {**self.unsigned(), "event_id": self.event_id, "signature": self.signature}

    @classmethod
    def from_dict(cls, d: dict) -> "Event":
        return cls(vin=d["vin"], type=d["type"], data=d.get("data", {}), org_id=d["org_id"],
                   timestamp=int(d["timestamp"]), nonce=d["nonce"],
                   event_id=d.get("event_id", ""), signature=d.get("signature", ""))


def make_event(kp: KeyPair, org_id: str, vin: str, type_: str, data: dict,
               timestamp: Optional[int] = None) -> Event:
    return Event(vin=vin.upper().strip(), type=type_, data=data, org_id=org_id,
                 timestamp=int(timestamp if timestamp is not None else time.time()),
                 nonce=os.urandom(8).hex()).sign(kp)


@dataclass
class Block:
    index: int
    timestamp: int
    prev_hash: str
    events: List[dict]
    proposer: str = ""
    round: int = 0
    merkle: str = ""
    hash: str = ""
    proposer_sig: str = ""
    endorsements: List[dict] = field(default_factory=list)   # [{org_id, signature}]
    meta: Dict[str, Any] = field(default_factory=dict)       # genesis: participant registry

    def header(self) -> dict:
        return {"index": self.index, "timestamp": self.timestamp, "prev_hash": self.prev_hash,
                "merkle": self.merkle, "proposer": self.proposer, "round": self.round,
                "meta": self.meta}

    def compute_merkle(self) -> str:
        return merkle_root([e["event_id"] for e in self.events])

    def compute_hash(self) -> str:
        return hash_obj(self.header())

    def seal_header(self) -> "Block":
        self.merkle = self.compute_merkle()
        self.hash = self.compute_hash()
        return self

    def to_dict(self) -> dict:
        return {**self.header(), "events": self.events, "hash": self.hash,
                "proposer_sig": self.proposer_sig, "endorsements": self.endorsements}

    @classmethod
    def from_dict(cls, d: dict) -> "Block":
        return cls(index=d["index"], timestamp=d["timestamp"], prev_hash=d["prev_hash"],
                   events=d["events"], proposer=d.get("proposer", ""), round=d.get("round", 0),
                   merkle=d.get("merkle", ""), hash=d.get("hash", ""),
                   proposer_sig=d.get("proposer_sig", ""),
                   endorsements=d.get("endorsements", []), meta=d.get("meta", {}))
