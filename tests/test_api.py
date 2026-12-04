# Member 2: Magan Jama

import pytest
from app import create_app
from vinchain.demo import VIN_CLEAN, VIN_LIEN, VIN_STOLEN, seed


@pytest.fixture
def client(tmp_path):
    return create_app(str(tmp_path)).test_client()


def test_pages_load(client):
    for p in ("/", "/static/app.js", "/static/style.css", "/api/schema", "/api/state", "/api/blocks", "/api/anchor"):
        assert client.get(p).status_code == 200


def test_demo_scenario_all_steps_as_expected(client):
    r = client.post("/api/demo").get_json()
    assert r["ok"] and all(s["ok"] for s in r["log"])
    assert sum("BLOCKED" in s["note"] for s in r["log"]) == 5
    assert client.post("/api/demo").status_code == 409          # cannot seed twice


def test_vehicle_lookup_verdicts(client):
    client.post("/api/demo")
    clean = client.get(f"/api/vehicle/{VIN_CLEAN}").get_json()["vehicle"]
    assert clean["stage"] == "DELIVERED" and clean["clean_title"]
    lien = client.get(f"/api/vehicle/{VIN_LIEN}").get_json()["vehicle"]
    assert not lien["clean_title"] and "lien" in lien["export_blockers"][0].lower()
    stolen = client.get(f"/api/vehicle/{VIN_STOLEN}").get_json()["vehicle"]
    assert stolen["stolen"]
    assert client.get("/api/vehicle/ZZZTESTEXJC000005").get_json()["found"] is False   # valid VIN, unknown
    assert client.get("/api/vehicle/NOTAVIN").status_code == 400


def test_lookup_does_not_corrupt_ledger(client):
    client.post("/api/demo")
    client.get(f"/api/vehicle/{VIN_CLEAN}")
    assert all(n["valid"] for n in client.get("/api/verify").get_json())


def test_submit_and_seal_flow(client):
    c = client.post("/api/party", json={"name": "Zed"}).get_json()["commitment"]
    ev = {"org_id": "REGISTRY-1", "vin": VIN_CLEAN, "type": "REGISTER",
          "data": {"owner_commitment": c, "make": "Acme", "model": "Sedan", "year": 2019}}
    assert client.post("/api/event", json=ev).status_code == 200
    assert client.post("/api/event", json=ev).status_code == 422          # duplicate registration
    assert client.post("/api/seal").status_code == 200
    assert client.post("/api/seal").status_code == 409                    # nothing pending
    assert client.get("/api/state").get_json()["height"] == 1


def test_api_rejects_bad_requests(client):
    assert client.post("/api/party", json={}).status_code == 400
    bad = client.post("/api/event", json={"org_id": "NOPE", "vin": VIN_CLEAN, "type": "REGISTER", "data": {}})
    assert bad.status_code == 422
    assert client.post("/api/tamper", json={"org_id": "EXPORT-CUSTOMS", "block": 5}).status_code == 400
    assert client.get("/api/proof/deadbeef").status_code == 404


def test_tamper_detect_heal_cycle(client):
    client.post("/api/demo")
    assert client.post("/api/tamper", json={"org_id": "POLICE", "block": 2}).status_code == 200
    v = {n["org_id"]: n for n in client.get("/api/verify").get_json()}
    assert not v["POLICE"]["valid"] and v["POLICE"]["errors"] and v["EXPORT-CUSTOMS"]["valid"]
    assert client.post("/api/heal", json={"org_id": "POLICE"}).get_json()["ok"]
    assert all(n["valid"] for n in client.get("/api/verify").get_json())


def test_reset_and_erase(client):
    client.post("/api/demo")
    parties = client.get("/api/state").get_json()["parties"]
    c = next(iter(parties))
    assert client.post("/api/erase", json={"commitment": c}).get_json()["ok"]
    assert client.post("/api/reset").get_json()["ok"]
    assert client.get("/api/state").get_json()["height"] == 0
