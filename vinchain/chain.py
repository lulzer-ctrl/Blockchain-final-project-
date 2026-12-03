"""Blockchain ledger with permissioned proof-of-authority consensus.

Member 1 Suril Shah: (Blockchain core): genesis, block building, full-chain validation,
round-robin proposer + >2/3 validator endorsement (BFT-style quorum),
longest-valid-chain replacement and the derived vehicle state.
"""
from __future__ import annotations

import copy
import time
from typing import Dict, List, Optional, Tuple

from .crypto import KeyPair, verify_signature, merkle_proof, verify_merkle_proof, hash_obj
from .models import Block, Event, Org
from .rules import RuleError, Vehicle, apply_event

MAX_CLOCK_SKEW = 300       # seconds an event/block may be ahead of the validator clock
GENESIS_PREV = "0" * 64


class ChainError(Exception):
    pass


def quorum(n_validators: int) -> int:
    """More than 2/3 of validators must endorse a block (tolerates f faulty
    validators when n >= 3f + 1)."""
    return (2 * n_validators) // 3 + 1


class Blockchain:
    def __init__(self, chain: Optional[List[Block]] = None):
        self.chain: List[Block] = []
        self.orgs: Dict[str, Org] = {}
        self.vehicles: Dict[str, Vehicle] = {}
        self.event_index: Dict[str, Tuple[int, int]] = {}   # event_id -> (block, pos)
        if chain:
            ok, errors = self.validate_chain(chain)
            if not ok:
                raise ChainError("; ".join(errors))
            self._load(chain)

    # ------------------------------------------------------------------ genesis
    @staticmethod
    def make_genesis(orgs: List[Org], timestamp: Optional[int] = None) -> Block:
        meta = {"network": "VINChain", "orgs": [o.to_dict() for o in orgs]}
        return Block(index=0, timestamp=int(timestamp or time.time()), prev_hash=GENESIS_PREV,
                     events=[], proposer="GENESIS", meta=meta).seal_header()

    @property
    def validators(self) -> List[str]:
        return [o.org_id for o in self.orgs.values() if o.validator]

    @property
    def head(self) -> Block:
        return self.chain[-1]

    def expected_proposer(self, index: int, round_: int, validators: Optional[List[str]] = None) -> str:
        vals = validators or self.validators
        return vals[(index - 1 + round_) % len(vals)]

    # --------------------------------------------------------------- validation
    @staticmethod
    def _orgs_from_genesis(g: Block) -> Dict[str, Org]:
        return {o["org_id"]: Org(**o) for o in g.meta.get("orgs", [])}

    def check_event(self, ev: Event, orgs: Dict[str, Org], vehicles: Dict[str, Vehicle],
                    seen: Dict[str, object], now: Optional[int] = None) -> None:
        """Full event validation: identity, signature, replay, role, business rule."""
        from .rules import ALLOWED_ROLE
        org = orgs.get(ev.org_id)
        if org is None:
            raise RuleError(f"Unknown organisation {ev.org_id!r} (not a consortium member)")
        if not ev.signature_ok(org.public_key):
            raise RuleError("Invalid digital signature")
        if ev.event_id in seen:
            raise RuleError("Duplicate event (replay)")
        if ev.type not in ALLOWED_ROLE:
            raise RuleError(f"Unknown event type {ev.type!r}")
        if org.role != ALLOWED_ROLE[ev.type]:
            raise RuleError(f"{org.role} is not authorised to sign {ev.type} "
                            f"(requires {ALLOWED_ROLE[ev.type]})")
        if ev.timestamp > (now or time.time()) + MAX_CLOCK_SKEW:
            raise RuleError("Event timestamp is in the future")
        apply_event(vehicles, ev, org.name)

    def validate_block(self, block: Block, prev: Block, orgs: Dict[str, Org],
                       vehicles: Dict[str, Vehicle], seen: Dict[str, object],
                       validators: List[str], check_quorum: bool = True) -> List[str]:
        """Return a list of problems (empty = valid). Mutates vehicles/seen only
        when the block is fully valid."""
        errs: List[str] = []
        if block.index != prev.index + 1:
            errs.append(f"index {block.index} does not follow {prev.index}")
        if block.prev_hash != prev.hash:
            errs.append("prev_hash does not match previous block (chain broken)")
        if block.hash != block.compute_hash():
            errs.append("block hash does not match header (header tampered)")
        if block.merkle != block.compute_merkle():
            errs.append("merkle root does not match events (event data tampered)")
        if block.timestamp < prev.timestamp:
            errs.append("timestamp earlier than previous block")
        if block.timestamp > time.time() + MAX_CLOCK_SKEW:
            errs.append("block timestamp in the future")
        # --- consensus: proposer + endorsements
        exp = self.expected_proposer(block.index, block.round, validators)
        if block.proposer != exp:
            errs.append(f"wrong proposer {block.proposer} (expected {exp})")
        good = set()
        for e in [{"org_id": block.proposer, "signature": block.proposer_sig}] + block.endorsements:
            o = orgs.get(e.get("org_id"))
            if o and o.validator and verify_signature(o.public_key, block.hash, e.get("signature", "")):
                good.add(o.org_id)
        if block.proposer not in good:
            errs.append("proposer signature invalid")
        if check_quorum and len(good) < quorum(len(validators)):
            errs.append(f"only {len(good)} valid validator signatures; need {quorum(len(validators))}")
        if not block.events:
            errs.append("empty block")
        if errs:
            return errs
        # --- events (apply on copies so a bad block leaves state untouched)
        v_copy, seen_copy = copy.deepcopy(vehicles), dict(seen)
        for pos, raw in enumerate(block.events):
            try:
                ev = Event.from_dict(raw)
                self.check_event(ev, orgs, v_copy, seen_copy, now=block.timestamp)
                seen_copy[ev.event_id] = (block.index, pos)
            except (RuleError, KeyError, ValueError, TypeError) as ex:
                errs.append(f"event #{pos}: {ex}")
        if not errs:
            vehicles.clear(); vehicles.update(v_copy)
            seen.clear(); seen.update(seen_copy)
        return errs

    def validate_chain(self, chain: List[Block]) -> Tuple[bool, List[str]]:
        """Replay the whole ledger from genesis. Returns (ok, errors)."""
        if not chain:
            return False, ["empty chain"]
        g = chain[0]
        if g.index != 0 or g.prev_hash != GENESIS_PREV or g.hash != g.compute_hash():
            return False, ["block 0: genesis invalid or tampered"]
        orgs = self._orgs_from_genesis(g)
        validators = [o.org_id for o in orgs.values() if o.validator]
        if not validators:
            return False, ["block 0: no validators defined"]
        vehicles: Dict[str, Vehicle] = {}
        seen: Dict[str, object] = {}
        errors: List[str] = []
        for prev, blk in zip(chain, chain[1:]):
            errs = self.validate_block(blk, prev, orgs, vehicles, seen, validators)
            errors += [f"block {blk.index}: {e}" for e in errs]
            if errs:
                break      # everything after a bad block is untrustworthy
        return (not errors), errors

    def verify(self) -> Tuple[bool, List[str]]:
        return self.validate_chain(self.chain)

    # ------------------------------------------------------------------- state
    def _load(self, chain: List[Block]) -> None:
        self.chain = list(chain)
        self.orgs = self._orgs_from_genesis(chain[0])
        self.vehicles, self.event_index = {}, {}
        for blk in chain[1:]:
            for pos, raw in enumerate(blk.events):
                ev = Event.from_dict(raw)
                apply_event(self.vehicles, ev)
                self.event_index[ev.event_id] = (blk.index, pos)

    @classmethod
    def from_genesis(cls, genesis: Block) -> "Blockchain":
        bc = cls()
        bc._load([genesis])
        return bc

    def append(self, block: Block) -> None:
        """Validate `block` against current state and add it."""
        v, s = copy.deepcopy(self.vehicles), dict(self.event_index)
        errs = self.validate_block(block, self.head, self.orgs, v, s, self.validators)
        if errs:
            raise ChainError("; ".join(errs))
        self.chain.append(block)
        self.vehicles, self.event_index = v, s

    def replace_if_better(self, other: List[Block]) -> bool:
        """Fork choice: adopt a strictly longer chain, but only if it is fully valid
        and shares our genesis."""
        if len(other) <= len(self.chain) or other[0].hash != self.chain[0].hash:
            return False
        ok, _ = self.validate_chain(other)
        if not ok:
            return False
        self._load(other)
        return True

    # -------------------------------------------------------------- block build
    def build_block(self, events: List[Event], proposer: str, kp: KeyPair,
                    round_: int = 0, timestamp: Optional[int] = None) -> Block:
        blk = Block(index=self.head.index + 1,
                    timestamp=max(int(timestamp or time.time()), self.head.timestamp),
                    prev_hash=self.head.hash, events=[e.to_dict() for e in events],
                    proposer=proposer, round=round_).seal_header()
        blk.proposer_sig = kp.sign(blk.hash)
        return blk

    # ----------------------------------------------------------------- queries
    def history(self, vin: str) -> List[dict]:
        out = []
        for blk in self.chain[1:]:
            for pos, raw in enumerate(blk.events):
                if raw["vin"] == vin:
                    org = self.orgs.get(raw["org_id"])
                    out.append({**copy.deepcopy(raw), "block": blk.index, "block_hash": blk.hash, "position": pos,
                                "org_name": org.name if org else raw["org_id"],
                                "role": org.role if org else "?"})
        return out

    def inclusion_proof(self, event_id: str) -> Optional[dict]:
        loc = self.event_index.get(event_id)
        if not loc:
            return None
        blk = self.chain[loc[0]]
        ids = [e["event_id"] for e in blk.events]
        proof = merkle_proof(ids, loc[1])
        return {"event_id": event_id, "block": blk.index, "merkle_root": blk.merkle,
                "proof": proof, "valid": verify_merkle_proof(event_id, proof, blk.merkle)}

    def anchor(self) -> dict:
        """Digest that can be published on a PUBLIC chain / newspaper / notary.
        Reveals no data, but lets anybody later prove the ledger was not rewritten."""
        return {"height": self.head.index, "head_hash": self.head.hash,
                "anchor": hash_obj({"height": self.head.index, "head": self.head.hash}),
                "timestamp": int(time.time())}
