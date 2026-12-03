# Member 1 Suril Shah

import json
import pytest
from conftest import VIN, register
from vinchain.chain import ChainError
from vinchain.network import Network


def test_seal_requires_pending(net):
    with pytest.raises(ChainError, match="No pending"):
        net.seal_block()


def test_proposer_rotates(net):
    register(net)
    net.make_and_submit("INSPECTOR-1", VIN, "INSPECTION", dict(result="pass", odometer_km=1))
    r = net.seal_block()
    assert r["block"]["proposer"] != net.reference().chain.chain[1].proposer


def test_consensus_survives_one_offline_validator_but_not_two(net):
    net.set_online("POLICE", False)
    register(net)                                  # 3 of 4 -> quorum met
    assert net.reference().chain.head.index == 1
    net.set_online("DEST-PORT", False)
    net.make_and_submit("INSPECTOR-1", VIN, "INSPECTION", dict(result="pass", odometer_km=1))
    with pytest.raises(ChainError, match="Consensus failed"):
        net.seal_block()
    assert len(net.mempool) == 1                   # events are kept, not lost
    net.set_online("DEST-PORT", True); net.set_online("POLICE", True)
    net.seal_block()
    assert all(n.chain.head.index == 2 for n in net.nodes)   # returning nodes catch up


def test_offline_proposer_is_skipped(net):
    net.set_online("REGISTRY-1", False)                # REGISTRY-1 is the round-robin proposer for block 1
    net.register_party({"name": "x"})
    owner = net.register_party({"name": "Demo Owner A"})
    net.make_and_submit("REGISTRY-1", VIN, "REGISTER", dict(owner_commitment=owner, make="a", model="b", year=2020))
    r = net.seal_block()
    assert r["block"]["proposer"] != "REGISTRY-1" and r["block"]["round"] >= 1
    assert net.reference().chain.verify()[0]


def test_tampered_node_is_isolated_and_heals(net):
    register(net)
    net.tamper("EXPORT-CUSTOMS", 1)
    assert not net.node("EXPORT-CUSTOMS").healthy()
    assert net.reference().chain.verify()[0]
    # tampered validator cannot endorse; the rest (3 of 4) still reach quorum
    net.make_and_submit("INSPECTOR-1", VIN, "INSPECTION", dict(result="pass", odometer_km=1))
    r = net.seal_block()
    assert any(l.startswith("EXPORT-CUSTOMS") and "REFUSED" in l for l in r["log"])
    assert "EXPORT-CUSTOMS" not in r["committed_on"]
    assert net.heal("EXPORT-CUSTOMS") and net.node("EXPORT-CUSTOMS").healthy()
    assert net.node("EXPORT-CUSTOMS").chain.head.index == net.reference().chain.head.index


def test_invalid_events_dropped_at_seal_time(net):
    owner = register(net)
    net.make_and_submit("LENDER-1", VIN, "LIEN_ADD", dict(lien_id="L", amount=1))
    net.mempool[0].data["amount"] = 2              # corrupt pending event after submission
    with pytest.raises(ChainError):
        net.seal_block()
    assert net.rejected and "signature" in net.rejected[-1]["reason"]


def test_persistence_roundtrip(tmp_path):
    n1 = Network(str(tmp_path)); register(n1)
    n2 = Network(str(tmp_path))
    assert n2.reference().chain.head.hash == n1.reference().chain.head.hash
    assert VIN in n2.reference().chain.vehicles
    assert n2.party_name(next(iter(n2.offchain))) == "Demo Owner A"


def test_corrupted_chain_file_is_not_trusted(tmp_path):
    n1 = Network(str(tmp_path)); register(n1)
    p = tmp_path / "chain.json"
    data = json.loads(p.read_text()); data[1]["events"][0]["data"]["year"] = 1900
    p.write_text(json.dumps(data))
    n2 = Network(str(tmp_path))
    assert n2.reference().chain.head.index == 0    # falls back to a fresh genesis, never loads bad data


def test_right_to_erasure_keeps_chain_valid(net):
    owner = register(net)
    assert net.party_name(owner) == "Demo Owner A"
    assert net.erase_party(owner)
    assert net.party_name(owner) == "(erased / unknown)"
    assert net.reference().chain.verify()[0]
    assert "Demo Owner A" not in json.dumps([b.to_dict() for b in net.reference().chain.chain])   # PII never on-chain


def test_reset(net):
    register(net); net.reset()
    assert net.reference().chain.head.index == 0 and not net.mempool
