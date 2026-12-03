# Member 1 Suril Shah
import copy
import pytest
from conftest import VIN, export_ready, register
from vinchain.chain import Blockchain, ChainError, quorum
from vinchain.crypto import KeyPair
from vinchain.models import Block, make_event
from vinchain.rules import RuleError


def build(net, blocks=2):
    register(net)
    net.make_and_submit("INSPECTOR-1", VIN, "INSPECTION", dict(result="pass", odometer_km=10)); net.seal_block()
    return net.reference().chain


def mutate(chain, fn):
    blocks = copy.deepcopy(chain.chain); fn(blocks)
    return Blockchain().validate_chain(blocks)


def test_quorum_math():
    assert [quorum(n) for n in (1, 3, 4, 7)] == [1, 3, 3, 5]


def test_fresh_chain_valid(net):
    ok, errs = build(net).verify()
    assert ok and not errs


def test_tampered_event_data_detected(net):
    ch = build(net)
    ok, errs = mutate(ch, lambda b: b[1].events[0]["data"].update(year=1999))
    assert not ok and "signature" in errs[0]


def test_tampered_event_and_recomputed_id_still_fails_signature(net):
    ch = build(net)
    from vinchain.crypto import hash_obj
    def f(b):
        e = b[1].events[0]; e["data"]["year"] = 1999
        e["event_id"] = hash_obj({k: e[k] for k in ("vin", "type", "data", "org_id", "timestamp", "nonce")})
        b[1].merkle = b[1].compute_merkle(); b[1].hash = b[1].compute_hash()
    ok, errs = mutate(ch, f)
    assert not ok       # attacker cannot forge the registry's signature / validator endorsements


def test_tampered_header_and_broken_link_detected(net):
    ch = build(net)
    ok, errs = mutate(ch, lambda b: setattr(b[1], "timestamp", b[1].timestamp + 1))
    assert not ok and "header tampered" in errs[0]
    ok, errs = mutate(ch, lambda b: setattr(b[2], "prev_hash", "f" * 64))
    assert not ok and "chain broken" in " ".join(errs)


def test_removed_block_detected(net):
    ch = build(net)
    ok, _ = mutate(ch, lambda b: b.pop(1))
    assert not ok


def test_rehashed_block_without_endorsements_rejected(net):
    ch = build(net)
    def f(b):
        b[2].timestamp += 5; b[2].seal_header()          # attacker re-hashes honestly...
    ok, errs = mutate(ch, f)
    assert not ok and any("signature" in e or "validator" in e for e in errs)   # ...but cannot re-sign


def test_wrong_proposer_and_insufficient_quorum(net):
    ch = build(net)
    ok, errs = mutate(ch, lambda b: b[1].endorsements.clear())
    assert not ok and "need 3" in " ".join(errs)
    def swap(b):
        b[1].endorsements = []; b[1].proposer = "EXPORT-CUSTOMS"; b[1].seal_header()
    ok, errs = mutate(ch, swap)
    assert not ok and "wrong proposer" in " ".join(errs)


def test_duplicate_endorsement_does_not_inflate_quorum(net):
    ch = build(net)
    def f(b):
        e = b[1].endorsements[0]; b[1].endorsements = [e, e, e]
    ok, errs = mutate(ch, f)
    assert not ok and "need 3" in " ".join(errs)


def test_non_validator_cannot_endorse(net):
    ch = build(net)
    kp = net.keys["LENDER-1"]
    def f(b):
        b[1].endorsements = [{"org_id": "LENDER-1", "signature": kp.sign(b[1].hash)}] * 3
    ok, _ = mutate(ch, f)
    assert not ok


def test_replay_of_signed_event_rejected(net):
    register(net)
    ref = net.reference().chain
    raw = ref.chain[1].events[0]
    from vinchain.models import Event
    with pytest.raises(RuleError, match="Duplicate event"):
        net.submit(Event.from_dict(raw))


def test_forged_signature_rejected_at_submission(net):
    evil = KeyPair.generate()
    ev = make_event(evil, "REGISTRY-1", VIN, "REGISTER", dict(owner_commitment="x", make="a", model="b", year=2020))
    with pytest.raises(RuleError, match="Invalid digital signature"):
        net.submit(ev)


def test_future_timestamp_rejected(net):
    ev = make_event(net.keys["REGISTRY-1"], "REGISTRY-1", VIN, "REGISTER",
                    dict(owner_commitment="x", make="a", model="b", year=2020), timestamp=2_000_000_000 * 2)
    with pytest.raises(RuleError, match="future"):
        net.submit(ev)


def test_history_and_inclusion_proof(net):
    ch = build(net)
    h = ch.history(VIN)
    assert [x["type"] for x in h] == ["REGISTER", "INSPECTION"]
    p = ch.inclusion_proof(h[0]["event_id"])
    assert p["valid"] and ch.inclusion_proof("nope") is None


def test_history_does_not_expose_internal_state(net):
    ch = build(net)
    ch.history(VIN)[0]["data"]["year"] = 1
    assert ch.verify()[0]                                   # regression: lookup must not mutate ledger


def test_longest_valid_chain_wins(net):
    ch = build(net)
    other = Blockchain(copy.deepcopy(ch.chain[:2]))
    assert other.replace_if_better(copy.deepcopy(ch.chain))
    assert len(other.chain) == len(ch.chain)
    bad = copy.deepcopy(ch.chain); bad[1].events[0]["data"]["year"] = 1
    short = Blockchain(copy.deepcopy(ch.chain[:2]))
    assert not short.replace_if_better(bad)                 # longer but invalid -> rejected
    assert not short.replace_if_better(copy.deepcopy(ch.chain[:2]))   # not longer


def test_anchor_changes_with_chain(net):
    register(net)
    a1 = net.reference().chain.anchor()["anchor"]
    net.make_and_submit("INSPECTOR-1", VIN, "INSPECTION", dict(result="pass", odometer_km=1)); net.seal_block()
    assert net.reference().chain.anchor()["anchor"] != a1
