"""VINChain web application (Flask).  Run:  python app.py  ->  http://127.0.0.1:5000

Member 1 Suril Shah: (Application / UI / API): REST endpoints + single-page interface.
"""
from __future__ import annotations

import os

from flask import Flask, jsonify, render_template, request

from vinchain.chain import ChainError
from vinchain.crypto import verify_merkle_proof
from vinchain.demo import seed
from vinchain.network import Network
from vinchain.rules import ALLOWED_ROLE, REQUIRED_FIELDS, RuleError, STAGES, valid_vin


def create_app(data_dir: str | None = None) -> Flask:
    app = Flask(__name__)
    net = Network(data_dir or os.environ.get("VINCHAIN_DATA", "data"))
    app.config["NET"] = net

    def err(msg, code=400):
        return jsonify({"ok": False, "error": str(msg)}), code

    @app.get("/")
    def index():
        return render_template("index.html")

    @app.get("/api/schema")
    def schema():
        return jsonify({"allowed_role": ALLOWED_ROLE, "required": REQUIRED_FIELDS, "stages": STAGES,
                        "orgs": [o.to_dict() for o in net.orgs.values()]})

    @app.get("/api/state")
    def state():
        ref = net.reference().chain
        return jsonify({
            "height": ref.head.index,
            "events": sum(len(b.events) for b in ref.chain),
            "vehicles": len(ref.vehicles),
            "head_hash": ref.head.hash,
            "quorum": f"{len(ref.validators) * 2 // 3 + 1} of {len(ref.validators)}",
            "mempool": [e.to_dict() for e in net.mempool],
            "nodes": [{"org_id": n.org_id, "name": n.name, "online": n.online,
                       "healthy": n.healthy(), "height": n.chain.head.index,
                       "head_hash": n.chain.head.hash} for n in net.nodes],
            "rejected": net.rejected[-15:][::-1],
            "parties": {c: r["data"].get("name") for c, r in net.offchain.items()},
        })

    @app.get("/api/vehicles")
    def vehicles():
        ref = net.reference().chain
        return jsonify([{"vin": v.vin, "make": v.make, "model": v.model, "year": v.year,
                         "stage": v.stage, "stolen": bool(v.stolen), "liens": len(v.liens),
                         "owner": net.party_name(v.owner_commitment)}
                        for v in ref.vehicles.values()])

    @app.get("/api/vehicle/<vin>")
    def vehicle(vin):
        vin = vin.upper().strip()
        if not valid_vin(vin):
            return err("Invalid VIN: must be 17 chars (no I/O/Q) with a correct check digit")
        ref = net.reference().chain
        v = ref.vehicles.get(vin)
        if v is None:
            return jsonify({"ok": True, "found": False, "vin": vin})
        hist = ref.history(vin)
        for h in hist:
            for k in ("owner_commitment", "to_commitment", "buyer_commitment"):
                if k in h["data"]:
                    h["data"][k.replace("commitment", "name")] = net.party_name(h["data"][k])
        d = v.to_dict()
        d["owner"] = net.party_name(v.owner_commitment)
        return jsonify({"ok": True, "found": True, "vehicle": d, "history": hist})

    @app.post("/api/party")
    def party():
        j = request.get_json(force=True)
        if not j.get("name"):
            return err("name required")
        c = net.register_party({k: j.get(k, "") for k in ("name", "address", "id_number")})
        return jsonify({"ok": True, "commitment": c})

    @app.post("/api/erase")
    def erase():
        c = (request.get_json(force=True) or {}).get("commitment", "")
        return jsonify({"ok": net.erase_party(c)})

    @app.post("/api/event")
    def event():
        j = request.get_json(force=True)
        try:
            ev = net.make_and_submit(j.get("org_id", ""), j.get("vin", ""), j.get("type", ""),
                                     j.get("data", {}))
            return jsonify({"ok": True, "event": ev})
        except RuleError as ex:
            return err(ex, 422)

    @app.post("/api/seal")
    def seal():
        try:
            return jsonify({"ok": True, **net.seal_block()})
        except ChainError as ex:
            return err(ex, 409)

    @app.get("/api/blocks")
    def blocks():
        ref = net.reference().chain
        return jsonify([{**b.to_dict(), "event_count": len(b.events)} for b in ref.chain][::-1])

    @app.get("/api/verify")
    def verify():
        out = []
        for n in net.nodes:
            ok, errs = n.chain.verify()
            out.append({"org_id": n.org_id, "name": n.name, "valid": ok, "errors": errs,
                        "height": n.chain.head.index})
        return jsonify(out)

    @app.post("/api/tamper")
    def tamper():
        j = request.get_json(force=True)
        try:
            return jsonify({"ok": True, "message": net.tamper(j["org_id"], int(j["block"]))})
        except (ChainError, IndexError, StopIteration, KeyError, ValueError) as ex:
            return err(ex)

    @app.post("/api/heal")
    def heal():
        j = request.get_json(force=True)
        try:
            return jsonify({"ok": net.heal(j["org_id"])})
        except StopIteration:
            return err("unknown node")

    @app.post("/api/node")
    def node_toggle():
        j = request.get_json(force=True)
        net.set_online(j["org_id"], bool(j["online"]))
        return jsonify({"ok": True})

    @app.get("/api/proof/<event_id>")
    def proof(event_id):
        p = net.reference().chain.inclusion_proof(event_id)
        return jsonify({"ok": bool(p), "proof": p}) if p else err("event not on chain", 404)

    @app.get("/api/anchor")
    def anchor():
        return jsonify(net.reference().chain.anchor())

    @app.post("/api/demo")
    def demo():
        if net.reference().chain.head.index > 0 or net.mempool:
            return err("Ledger is not empty - press 'Reset ledger' first", 409)
        return jsonify({"ok": True, "log": seed(net)})

    @app.post("/api/reset")
    def reset():
        net.reset()
        return jsonify({"ok": True})

    return app


if __name__ == "__main__":
    create_app().run(host="127.0.0.1", port=int(os.environ.get("PORT", 5000)), debug=False)
