"""Simulated consortium network: several nodes, a shared mempool, block sealing
with round-robin proposer + endorsements, tamper detection and healing.

Member 1 Suril Shah: consensus orchestration and persistence.
"""
from __future__ import annotations

import copy
import json
import os
import time
from typing import Dict, List, Optional

from .chain import Blockchain, ChainError, quorum
from .crypto import KeyPair, commit
from .models import Block, Event, Org, make_event
from .rules import RuleError, apply_event

# (org_id, name, role, is_validator)
DEFAULT_ORGS = [
    ("REGISTRY-1",   "Provincial Vehicle Registry",        "REGISTRY",     True),
    ("EXPORT-CUSTOMS",     "Export Customs Agency",   "CUSTOMS_CA",   True),
    ("POLICE",   "Police Stolen-Vehicle Unit", "POLICE",   True),
    ("DEST-PORT", "Destination Port Authority",       "PORT",         True),
    ("SELLER-1", "Example Auto Exports Inc.",       "SELLER",       False),
    ("LENDER-1", "Example Credit Union",              "LENDER",       False),
    ("LENDER-2", "Sample Auto Finance",         "LENDER",       False),
    ("INSPECTOR-1", "Sample Inspection Station",   "INSPECTOR",    False),
    ("FORWARDER-1", "Sample Freight Forwarders",  "FORWARDER",    False),
    ("IMPORT-CUSTOMS", "Destination Customs Agency", "CUSTOMS_DEST", False),
    ("BUYER-1", "Example Overseas Buyer Ltd",    "BUYER",        False),
    ("INSURER-1", "Sample Insurance (observer)",  "INSURER",      False),
]


class Node:
    def __init__(self, name: str, chain: Blockchain, org_id: str):
        self.name, self.org_id, self.chain = name, org_id, chain
        self.online = True

    def healthy(self) -> bool:
        return self.chain.verify()[0]


class Network:
    def __init__(self, data_dir: str = "data", clock=time.time):
        self.data_dir = data_dir
        self.clock = clock
        os.makedirs(os.path.join(data_dir, "keys"), exist_ok=True)
        self.keys: Dict[str, KeyPair] = {}
        orgs = []
        for oid, name, role, val in DEFAULT_ORGS:
            self.keys[oid] = KeyPair.load_or_create(os.path.join(data_dir, "keys", f"{oid}.pem"))
            orgs.append(Org(oid, name, role, self.keys[oid].public_hex, val))
        self.orgs = {o.org_id: o for o in orgs}
        self.mempool: List[Event] = []
        self.rejected: List[dict] = []            # audit log of refused submissions
        self.offchain: Dict[str, dict] = {}       # commitment -> {data, salt}  (erasable)
        self.nodes: List[Node] = []
        self._chain_file = os.path.join(data_dir, "chain.json")
        self._off_file = os.path.join(data_dir, "offchain.json")
        self._load_or_init(orgs)

    # --------------------------------------------------------------- bootstrap
    def _load_or_init(self, orgs: List[Org]) -> None:
        genesis = None
        if os.path.exists(self._chain_file):
            try:
                with open(self._chain_file) as f:
                    blocks = [Block.from_dict(b) for b in json.load(f)]
                Blockchain(blocks)                          # validates the whole file
                chain_blocks = blocks
            except Exception:
                chain_blocks = None
        else:
            chain_blocks = None
        if chain_blocks is None:
            g = Blockchain.make_genesis(orgs, int(self.clock()))
            chain_blocks = [g]
        validators = [o for o in orgs if o.validator]
        for v in validators:
            bc = Blockchain(copy.deepcopy(chain_blocks))
            self.nodes.append(Node(f"Node-{v.org_id}", bc, v.org_id))
        if os.path.exists(self._off_file):
            with open(self._off_file) as f:
                self.offchain = json.load(f)
        self.orgs = self.nodes[0].chain.orgs

    def reset(self) -> None:
        for p in (self._chain_file, self._off_file):
            if os.path.exists(p):
                os.remove(p)
        self.nodes.clear(); self.mempool.clear(); self.rejected.clear(); self.offchain.clear()
        self._load_or_init(list(self.orgs.values()))

    def save(self) -> None:
        best = self.reference().chain.chain
        with open(self._chain_file, "w") as f:
            json.dump([b.to_dict() for b in best], f)
        with open(self._off_file, "w") as f:
            json.dump(self.offchain, f)

    # -------------------------------------------------------------- node access
    def node(self, org_id: str) -> Node:
        return next(n for n in self.nodes if n.org_id == org_id)

    def reference(self) -> Node:
        """A healthy, online node with the longest chain (what the UI reads)."""
        cands = [n for n in self.nodes if n.healthy()]
        if not cands:
            raise ChainError("No healthy node available")
        return max(cands, key=lambda n: len(n.chain.chain))

    # ------------------------------------------------------- privacy off-chain
    def register_party(self, data: dict) -> str:
        c, salt = commit(data)
        self.offchain[c] = {"data": data, "salt": salt}
        self.save()
        return c

    def erase_party(self, commitment: str) -> bool:
        """Right to erasure: delete personal data; on-chain hash stays but is now
        meaningless (cannot be reversed or linked)."""
        ok = self.offchain.pop(commitment, None) is not None
        self.save()
        return ok

    def party_name(self, commitment: str) -> str:
        rec = self.offchain.get(commitment)
        return rec["data"].get("name", "?") if rec else "(erased / unknown)"

    # ------------------------------------------------------------- submissions
    def submit(self, ev: Event) -> dict:
        """Validate against reference state + mempool, then queue."""
        ref = self.reference().chain
        vehicles = {k: copy.deepcopy(v) for k, v in ref.vehicles.items()}
        seen = dict(ref.event_index)
        now = int(self.clock())
        try:
            for p in self.mempool:                       # state as if pending were applied
                ref.check_event(p, ref.orgs, vehicles, seen, now)
                seen[p.event_id] = (-1, -1)
            ref.check_event(ev, ref.orgs, vehicles, seen, now)
        except (RuleError, KeyError, ValueError, TypeError) as ex:
            self.rejected.append({"event": ev.to_dict(), "reason": str(ex), "at": now})
            self.rejected = self.rejected[-100:]
            raise RuleError(str(ex))
        self.mempool.append(ev)
        return ev.to_dict()

    def make_and_submit(self, org_id: str, vin: str, type_: str, data: dict) -> dict:
        if org_id not in self.keys:
            raise RuleError(f"Unknown organisation {org_id!r}")
        return self.submit(make_event(self.keys[org_id], org_id, vin, type_, data, int(self.clock())))

    # ------------------------------------------------------------ block sealing
    def seal_block(self) -> dict:
        """Take pending events, choose the proposer (round-robin, skipping offline
        validators), collect endorsements and commit to every node."""
        if not self.mempool:
            raise ChainError("No pending events")
        ref = self.reference().chain
        validators = ref.validators
        index = ref.head.index + 1
        # pick proposer: first online & healthy validator starting from round-robin slot
        round_, proposer_node = 0, None
        while round_ < len(validators):
            pid = ref.expected_proposer(index, round_)
            n = self.node(pid)
            if n.online and n.healthy():
                proposer_node = n; break
            round_ += 1
        if proposer_node is None:
            raise ChainError("No online validator can propose")
        # keep only events that are still valid (drop & log the rest)
        vehicles = {k: copy.deepcopy(v) for k, v in ref.vehicles.items()}
        seen, good = dict(ref.event_index), []
        for ev in self.mempool:
            try:
                ref.check_event(ev, ref.orgs, vehicles, seen, int(self.clock()))
                seen[ev.event_id] = (-1, -1); good.append(ev)
            except RuleError as ex:
                self.rejected.append({"event": ev.to_dict(), "reason": str(ex), "at": int(self.clock())})
        self.mempool.clear()
        if not good:
            raise ChainError("All pending events were rejected")
        blk = proposer_node.chain.build_block(good, proposer_node.org_id,
                                              self.keys[proposer_node.org_id], round_, int(self.clock()))
        # each validator independently re-validates before endorsing
        log = [f"{proposer_node.org_id} proposed block {blk.index} (round {round_})"]
        for n in self.nodes:
            if n is proposer_node:
                continue
            if not n.online:
                log.append(f"{n.org_id}: offline - no endorsement"); continue
            v = {k: copy.deepcopy(x) for k, x in n.chain.vehicles.items()}
            probe = copy.deepcopy(blk)
            errs = n.chain.validate_block(probe, n.chain.head, n.chain.orgs, v,
                                          dict(n.chain.event_index), n.chain.validators,
                                          check_quorum=False) \
                if n.healthy() else ["node's own chain is corrupt"]
            if errs:
                log.append(f"{n.org_id}: REFUSED ({'; '.join(errs)})"); continue
            blk.endorsements.append({"org_id": n.org_id, "signature": self.keys[n.org_id].sign(blk.hash)})
            log.append(f"{n.org_id}: endorsed")
        need = quorum(len(validators))
        got = len(blk.endorsements) + 1
        if got < need:
            self.mempool = good + self.mempool          # put back; consensus failed
            raise ChainError(f"Consensus failed: {got}/{len(validators)} endorsements, need {need}")
        applied = []
        for n in self.nodes:
            if not n.online or not n.healthy():      # corrupt nodes must heal before committing
                continue
            try:
                n.chain.append(copy.deepcopy(blk)); applied.append(n.org_id)
            except ChainError:
                pass
        self.save()
        return {"block": blk.to_dict(), "log": log, "committed_on": applied,
                "quorum": f"{got}/{len(validators)} (need {need})"}

    # -------------------------------------------------------- attack & recovery
    def tamper(self, org_id: str, block_index: int, new_amount: Optional[float] = None) -> str:
        """DEMO ONLY: an insider edits history on ONE node's copy."""
        n = self.node(org_id)
        blk = n.chain.chain[block_index]
        if not blk.events:
            raise ChainError("Genesis has no events to tamper with")
        ev = blk.events[0]
        ev["data"] = {**ev["data"], "tampered": True}
        if ev["type"] == "LIEN_RELEASE" or ev["type"] == "LIEN_ADD":
            ev["data"]["amount"] = new_amount if new_amount is not None else 1
        return f"Edited event {ev['type']} in block {block_index} on {n.name} (no re-signing possible)"

    def heal(self, org_id: str) -> bool:
        """Sync a node from peers: adopt the longest valid chain; if equal length but
        self is corrupt, copy from a healthy peer."""
        n = self.node(org_id)
        peers = [p for p in self.nodes if p is not n and p.healthy()]
        if not peers:
            return False
        best = max(peers, key=lambda p: len(p.chain.chain))
        if n.healthy() and len(best.chain.chain) <= len(n.chain.chain):
            return False
        n.chain = Blockchain(copy.deepcopy(best.chain.chain))
        return True

    def set_online(self, org_id: str, online: bool) -> None:
        n = self.node(org_id)
        n.online = online
        if online:
            self.heal(org_id)         # catch up on blocks missed while offline
