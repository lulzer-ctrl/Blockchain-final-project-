"""Business rules ("smart-contract logic") enforced by every validator.

Member 1 Suril Shah: (Rules): VIN validation and the per-vehicle state
machine that rejects stolen / lien-encumbered / duplicated exports.
"""
from __future__ import annotations

import copy
import os
import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional

from .models import Event, EVENT_TYPES


class RuleError(Exception):
    """An event violates a ledger rule."""


# --------------------------------------------------------------------------- #
# VIN validation (ISO 3779 / North-American check digit)
# --------------------------------------------------------------------------- #
_TRANSLIT = {**{str(i): i for i in range(10)},
             **dict(zip("ABCDEFGH", range(1, 9))),
             **dict(zip("JKLMN", range(1, 6))), "P": 7, "R": 9,
             **dict(zip("STUVWXYZ", range(2, 10)))}
_WEIGHTS = [8, 7, 6, 5, 4, 3, 2, 10, 0, 9, 8, 7, 6, 5, 4, 3, 2]
_VIN_RE = re.compile(r"^[A-HJ-NPR-Z0-9]{17}$")      # I, O, Q are never used


def vin_check_digit(vin: str) -> str:
    total = sum(_TRANSLIT[c] * w for c, w in zip(vin, _WEIGHTS))
    r = total % 11
    return "X" if r == 10 else str(r)


def strict_vin() -> bool:
    """Check digit is mandatory for North-American VINs. Set VINCHAIN_STRICT_VIN=0
    to accept any well-formed 17-character VIN (e.g. vehicles built for other markets)."""
    return os.environ.get("VINCHAIN_STRICT_VIN", "1") != "0"


def valid_vin(vin: str) -> bool:
    if not _VIN_RE.match(vin):
        return False
    return vin[8] == vin_check_digit(vin) if strict_vin() else True


def make_vin(body16: str) -> str:
    """Helper for demos/tests: pass 16 chars (position 9 is a placeholder '0')."""
    v = body16[:8] + "0" + body16[8:]
    return v[:8] + vin_check_digit(v) + v[9:]


# --------------------------------------------------------------------------- #
# Which organisation role may sign which event
# --------------------------------------------------------------------------- #
ALLOWED_ROLE = {
    "REGISTER": "REGISTRY", "TRANSFER": "REGISTRY",
    "LIEN_ADD": "LENDER", "LIEN_RELEASE": "LENDER",
    "STOLEN_REPORT": "POLICE", "STOLEN_CLEAR": "POLICE",
    "INSPECTION": "INSPECTOR",
    "EXPORT_LISTING": "SELLER",
    "EXPORT_CLEARANCE": "CUSTOMS_CA",
    "LOADED": "FORWARDER", "ARRIVED": "PORT",
    "IMPORT_CLEARED": "CUSTOMS_DEST", "DELIVERED": "BUYER",
}

REQUIRED_FIELDS = {
    "REGISTER": ["owner_commitment", "make", "model", "year"],
    "TRANSFER": ["to_commitment"],
    "LIEN_ADD": ["lien_id", "amount"],
    "LIEN_RELEASE": ["lien_id"],
    "STOLEN_REPORT": ["report_no"],
    "STOLEN_CLEAR": ["report_no"],
    "INSPECTION": ["result", "odometer_km"],
    "EXPORT_LISTING": ["owner_commitment", "destination_country"],
    "EXPORT_CLEARANCE": ["destination_country"],
    "LOADED": ["container_no", "vessel"],
    "ARRIVED": ["port"],
    "IMPORT_CLEARED": ["declaration_no"],
    "DELIVERED": ["buyer_commitment"],
}

STAGES = ["UNREGISTERED", "REGISTERED", "LISTED", "EXPORT_CLEARED",
          "LOADED", "ARRIVED", "IMPORT_CLEARED", "DELIVERED"]


@dataclass
class Vehicle:
    vin: str
    make: str = ""
    model: str = ""
    year: int = 0
    owner_commitment: str = ""
    liens: Dict[str, dict] = field(default_factory=dict)       # active liens only
    stolen: Optional[dict] = None                              # active stolen report
    odometer_km: int = 0
    last_inspection: Optional[dict] = None
    listing: Optional[dict] = None
    export_cleared: Optional[dict] = None
    loaded: Optional[dict] = None
    arrived: Optional[dict] = None
    import_cleared: Optional[dict] = None
    delivered: Optional[dict] = None
    used_lien_ids: List[str] = field(default_factory=list)
    event_ids: List[str] = field(default_factory=list)

    @property
    def stage(self) -> str:
        for name, attr in (("DELIVERED", self.delivered), ("IMPORT_CLEARED", self.import_cleared),
                           ("ARRIVED", self.arrived), ("LOADED", self.loaded),
                           ("EXPORT_CLEARED", self.export_cleared), ("LISTED", self.listing)):
            if attr:
                return name
        return "REGISTERED"

    def export_blockers(self) -> List[str]:
        """Why this vehicle could NOT be cleared for export right now."""
        out = []
        if self.stolen:
            out.append(f"Reported stolen (report {self.stolen['report_no']})")
        if self.liens:
            out.append("Active lien(s): " + ", ".join(
                f"{k} ({v['lender']})" for k, v in self.liens.items()))
        if not self.last_inspection:
            out.append("No inspection on record")
        elif self.last_inspection["result"] != "pass":
            out.append("Latest inspection failed")
        if not self.listing:
            out.append("No export listing by the registered owner")
        elif self.listing["owner_commitment"] != self.owner_commitment:
            out.append("Listing was not made by the current registered owner")
        if self.export_cleared:
            out.append("Already export-cleared (duplicate clearance)")
        return out

    def to_dict(self) -> dict:
        d = {k: v for k, v in self.__dict__.items() if k not in ("used_lien_ids", "event_ids")}
        d["stage"] = self.stage
        d["export_blockers"] = self.export_blockers()
        d["clean_title"] = not self.stolen and not self.liens
        return d


def _need(cond: bool, msg: str):
    if not cond:
        raise RuleError(msg)


def apply_event(vehicles: Dict[str, Vehicle], ev: Event, org_name: str = "") -> None:
    """Validate `ev` against the current state and mutate `vehicles` on success.
    Raises RuleError (state untouched) when a rule is broken."""
    _need(ev.type in EVENT_TYPES, f"Unknown event type {ev.type!r}")
    _need(valid_vin(ev.vin), f"Invalid VIN {ev.vin!r} (format / check digit)")
    missing = [f for f in REQUIRED_FIELDS[ev.type] if ev.data.get(f) in (None, "")]
    _need(not missing, f"Missing field(s): {', '.join(missing)}")
    d, ts, who = ev.data, ev.timestamp, ev.org_id
    stamp = {"by": who, "at": ts}

    if ev.type == "REGISTER":
        _need(ev.vin not in vehicles, "VIN already registered")
        _need(str(d["year"]).isdigit() and 1950 <= int(d["year"]) <= 2100, "Invalid model year")
        vehicles[ev.vin] = Vehicle(ev.vin, d["make"], d["model"], int(d["year"]),
                                   d["owner_commitment"])
        vehicles[ev.vin].event_ids.append(ev.event_id)
        return

    v = vehicles.get(ev.vin)
    _need(v is not None, "VIN not registered - register it first")
    _need(not v.delivered, "Vehicle already delivered; record is closed")
    work = copy.deepcopy(v)          # apply to a copy so a failure leaves state untouched

    if ev.type == "TRANSFER":
        _need(not work.export_cleared, "Cannot transfer ownership after export clearance")
        _need(not work.stolen, "Cannot transfer a vehicle reported stolen")
        _need(not work.liens, "Cannot transfer ownership while a lien is active")
        _need(d["to_commitment"] != work.owner_commitment, "New owner equals current owner")
        work.owner_commitment, work.listing = d["to_commitment"], None   # old listing void
    elif ev.type == "LIEN_ADD":
        _need(not work.export_cleared, "Cannot add a lien after export clearance")
        _need(d["lien_id"] not in work.used_lien_ids, "Lien id already used")
        _need(float(d["amount"]) > 0, "Lien amount must be positive")
        work.liens[d["lien_id"]] = {"lender": who, "amount": float(d["amount"]), "at": ts}
        work.used_lien_ids.append(d["lien_id"])
    elif ev.type == "LIEN_RELEASE":
        lien = work.liens.get(d["lien_id"])
        _need(lien is not None, "No such active lien")
        _need(lien["lender"] == who, "Only the lender that registered the lien can release it")
        del work.liens[d["lien_id"]]
    elif ev.type == "STOLEN_REPORT":
        _need(not work.stolen, "Already reported stolen")
        work.stolen = {"report_no": d["report_no"], **stamp}
    elif ev.type == "STOLEN_CLEAR":
        _need(work.stolen is not None, "No active stolen report")
        _need(work.stolen["report_no"] == d["report_no"], "Report number does not match")
        work.stolen = None
    elif ev.type == "INSPECTION":
        _need(not work.export_cleared, "Inspection must precede export clearance")
        _need(d["result"] in ("pass", "fail"), "Result must be 'pass' or 'fail'")
        km = int(d["odometer_km"])
        _need(km >= 0, "Odometer cannot be negative")
        _need(km >= work.odometer_km, f"Odometer rollback detected ({km} < {work.odometer_km} km)")
        work.odometer_km = km
        work.last_inspection = {"result": d["result"], "odometer_km": km, **stamp}
    elif ev.type == "EXPORT_LISTING":
        _need(not work.export_cleared, "Already export-cleared")
        _need(d["owner_commitment"] == work.owner_commitment,
              "Seller is not the registered owner (possible forged paperwork)")
        _need(not work.stolen, "Cannot list a vehicle reported stolen")
        work.listing = {"owner_commitment": d["owner_commitment"],
                        "destination_country": d["destination_country"], **stamp}
    elif ev.type == "EXPORT_CLEARANCE":
        blockers = work.export_blockers()
        _need(not blockers, "Export refused: " + "; ".join(blockers))
        _need(d["destination_country"] == work.listing["destination_country"],
              "Destination differs from the export listing")
        work.export_cleared = {"destination_country": d["destination_country"], **stamp}
    elif ev.type == "LOADED":
        _need(work.export_cleared is not None, "No export clearance on record")
        _need(not work.stolen, "Vehicle reported stolen")
        _need(not work.loaded, "Already loaded")
        work.loaded = {"container_no": d["container_no"], "vessel": d["vessel"], **stamp}
    elif ev.type == "ARRIVED":
        _need(work.loaded is not None, "Vehicle was never loaded")
        _need(not work.arrived, "Arrival already recorded")
        work.arrived = {"port": d["port"], **stamp}
    elif ev.type == "IMPORT_CLEARED":
        _need(work.arrived is not None, "Vehicle has not arrived")
        _need(not work.stolen, "Vehicle reported stolen - import refused")
        _need(not work.import_cleared, "Import already cleared")
        work.import_cleared = {"declaration_no": d["declaration_no"], **stamp}
    elif ev.type == "DELIVERED":
        _need(work.import_cleared is not None, "Import not cleared")
        work.delivered = {"buyer_commitment": d["buyer_commitment"], **stamp}
        work.owner_commitment = d["buyer_commitment"]

    work.event_ids.append(ev.event_id)
    vehicles[ev.vin] = work
