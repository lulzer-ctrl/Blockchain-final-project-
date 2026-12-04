"""Member 2: Magan Jama: Scripted demo scenario: one clean vehicle travels end-to-end, two fraud
attempts are blocked. Used by the UI ("Load demo data") and by the tests."""
from __future__ import annotations

from .chain import ChainError
from .network import Network
from .rules import RuleError, make_vin

VIN_CLEAN = make_vin("ZZZTESTAJC000001")      # 2019 Acme Sedan  - honest export
VIN_LIEN = make_vin("ZZZTESTBJC000002")       # 2018 Acme Hatchback - financed (lien)
VIN_STOLEN = make_vin("ZZZTESTCJC000003")     # 2013 Acme Pickup     - stolen


def seed(net: Network) -> list[dict]:
    """Returns a step log: [{step, ok, note}]"""
    log = []

    def step(label, fn, expect_fail=False):
        try:
            fn()
            log.append({"step": label, "ok": not expect_fail, "note": "accepted"})
        except (RuleError, ChainError) as ex:
            log.append({"step": label, "ok": expect_fail,
                        "note": ("BLOCKED as expected: " if expect_fail else "FAILED: ") + str(ex)})

    sub = net.make_and_submit
    alice = net.register_party({"name": "Demo Owner A", "address": "1 Example Street, Sampletown"})
    bob = net.register_party({"name": "Demo Owner B", "address": "2 Example Street, Sampletown"})
    dealer = net.register_party({"name": "Example Auto Exports Inc.", "address": "3 Example Street, Sampletown"})
    mallory = net.register_party({"name": "Demo Fraudster", "address": "unknown"})
    buyer = net.register_party({"name": "Example Overseas Buyer Ltd", "address": "Overseas address (fictional)"})

    # ---- Vehicle 1: honest end-to-end export
    v = VIN_CLEAN
    step("Registry registers Acme Sedan to Demo Owner A", lambda: sub("REGISTRY-1", v, "REGISTER",
         dict(owner_commitment=alice, make="Acme", model="Sedan", year=2019)))
    step("Registry transfers title Demo Owner A -> Example Auto Exports", lambda: sub("REGISTRY-1", v, "TRANSFER",
         dict(to_commitment=dealer)))
    step("Seal block 1", net.seal_block)
    step("Dealer lists the car for export to the destination country", lambda: sub("SELLER-1", v, "EXPORT_LISTING",
         dict(owner_commitment=dealer, destination_country="XX")))
    step("Inspection passes (52,100 km)", lambda: sub("INSPECTOR-1", v, "INSPECTION",
         dict(result="pass", odometer_km=52100)))
    step("Seal block 2", net.seal_block)
    step("EXPORT-CUSTOMS clears export", lambda: sub("EXPORT-CUSTOMS", v, "EXPORT_CLEARANCE",
         dict(destination_country="XX")))
    step("Forwarder loads container", lambda: sub("FORWARDER-1", v, "LOADED",
         dict(container_no="EXMP1234567", vessel="MV Example Vessel")))
    step("Seal block 3", net.seal_block)
    step("Destination port records arrival", lambda: sub("DEST-PORT", v, "ARRIVED", dict(port="Port X")))
    step("Destination customs clears import", lambda: sub("IMPORT-CUSTOMS", v, "IMPORT_CLEARED",
         dict(declaration_no="DECL-2026-0001")))
    step("Buyer confirms delivery", lambda: sub("BUYER-1", v, "DELIVERED",
         dict(buyer_commitment=buyer)))
    step("Seal block 4", net.seal_block)

    # ---- Vehicle 2: financed car, owner tries to export it
    v = VIN_LIEN
    step("Registry registers Acme Hatchback to Demo Owner B", lambda: sub("REGISTRY-1", v, "REGISTER",
         dict(owner_commitment=bob, make="Acme", model="Hatchback", year=2018)))
    step("Example Credit Union registers a $11,500 lien", lambda: sub("LENDER-1", v, "LIEN_ADD",
         dict(lien_id="MCU-2201", amount=11500)))
    step("Seal block 5", net.seal_block)
    step("Demo Owner B lists the financed car for export", lambda: sub("SELLER-1", v, "EXPORT_LISTING",
         dict(owner_commitment=bob, destination_country="XX")))
    step("Inspection passes", lambda: sub("INSPECTOR-1", v, "INSPECTION",
         dict(result="pass", odometer_km=64000)))
    step("Seal block 6", net.seal_block)
    step("EXPORT-CUSTOMS tries to clear export (lien still active)", lambda: sub("EXPORT-CUSTOMS", v,
         "EXPORT_CLEARANCE", dict(destination_country="XX")), expect_fail=True)
    step("Another lender tries to release the lien (not theirs)", lambda: sub("LENDER-2", v,
         "LIEN_RELEASE", dict(lien_id="MCU-2201")), expect_fail=True)

    # ---- Vehicle 3: stolen car, forged paperwork
    v = VIN_STOLEN
    step("Registry registers Acme Pickup to Demo Owner A", lambda: sub("REGISTRY-1", v, "REGISTER",
         dict(owner_commitment=alice, make="Acme", model="Pickup", year=2013)))
    step("Police record the vehicle as stolen", lambda: sub("POLICE", v, "STOLEN_REPORT",
         dict(report_no="RPT-2026-0001")))
    step("Seal block 7", net.seal_block)
    step("Demo Fraudster (not the owner) lists it with forged paperwork", lambda: sub("SELLER-1", v,
         "EXPORT_LISTING", dict(owner_commitment=mallory, destination_country="XX")), expect_fail=True)
    step("Dealer lists it as the real owner", lambda: sub("SELLER-1", v, "EXPORT_LISTING",
         dict(owner_commitment=alice, destination_country="XX")), expect_fail=True)
    step("A lender tries to sign a customs clearance (wrong role)", lambda: sub("LENDER-1", v,
         "EXPORT_CLEARANCE", dict(destination_country="XX")), expect_fail=True)
    return log
