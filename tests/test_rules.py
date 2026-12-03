# Member 1 Suril Shah

import pytest
from conftest import VIN, export_ready, register
from vinchain.rules import RuleError, make_vin, valid_vin, vin_check_digit


def test_vin_validation():
    assert valid_vin("ZZZTESTEXJC000005")
    assert not valid_vin("ZZZTESTE0JC000005")        # bad check digit
    assert not valid_vin("ZZZTESTEXJC00000")         # 16 chars
    assert not valid_vin("ZZZTESTEXJC00000I")        # letter I forbidden
    assert not valid_vin("")
    assert valid_vin(make_vin("ZZZTESTBJC000002"))
    assert vin_check_digit("11111111111111111") == "1"


def test_register_rejects_bad_input(net):
    owner = net.register_party({"name": "A"})
    with pytest.raises(RuleError, match="Invalid VIN"):
        net.make_and_submit("REGISTRY-1", "BADVIN", "REGISTER", dict(owner_commitment=owner, make="x", model="y", year=2020))
    with pytest.raises(RuleError, match="Missing field"):
        net.make_and_submit("REGISTRY-1", VIN, "REGISTER", dict(owner_commitment=owner, make="x"))
    with pytest.raises(RuleError, match="model year"):
        net.make_and_submit("REGISTRY-1", VIN, "REGISTER", dict(owner_commitment=owner, make="x", model="y", year=1800))


def test_duplicate_registration_rejected(net):
    owner = register(net)
    with pytest.raises(RuleError, match="already registered"):
        net.make_and_submit("REGISTRY-1", VIN, "REGISTER", dict(owner_commitment=owner, make="a", model="b", year=2020))


def test_duplicate_in_same_mempool_rejected(net):
    owner = register(net, seal=False)
    with pytest.raises(RuleError, match="already registered"):
        net.make_and_submit("REGISTRY-1", VIN, "REGISTER", dict(owner_commitment=owner, make="a", model="b", year=2020))


def test_unregistered_vin_rejected(net):
    with pytest.raises(RuleError, match="not registered"):
        net.make_and_submit("POLICE", VIN, "STOLEN_REPORT", dict(report_no="R1"))


def test_wrong_role_rejected(net):
    register(net)
    with pytest.raises(RuleError, match="not authorised"):
        net.make_and_submit("LENDER-1", VIN, "STOLEN_REPORT", dict(report_no="R1"))
    with pytest.raises(RuleError, match="not authorised"):
        net.make_and_submit("EXPORT-CUSTOMS", VIN, "LIEN_ADD", dict(lien_id="L", amount=1))


def test_unknown_org_rejected(net):
    with pytest.raises(RuleError, match="Unknown organisation"):
        net.make_and_submit("EVIL-CORP", VIN, "REGISTER", {})


def test_export_blocked_by_lien_until_released(net):
    export_ready(net)
    net.make_and_submit("LENDER-1", VIN, "LIEN_ADD", dict(lien_id="L1", amount=5000)); net.seal_block()
    with pytest.raises(RuleError, match="Active lien"):
        net.make_and_submit("EXPORT-CUSTOMS", VIN, "EXPORT_CLEARANCE", dict(destination_country="XX"))
    with pytest.raises(RuleError, match="Only the lender"):
        net.make_and_submit("LENDER-2", VIN, "LIEN_RELEASE", dict(lien_id="L1"))
    net.make_and_submit("LENDER-1", VIN, "LIEN_RELEASE", dict(lien_id="L1")); net.seal_block()
    net.make_and_submit("EXPORT-CUSTOMS", VIN, "EXPORT_CLEARANCE", dict(destination_country="XX")); net.seal_block()
    assert net.reference().chain.vehicles[VIN].stage == "EXPORT_CLEARED"


def test_lien_id_cannot_be_reused_and_amount_positive(net):
    register(net)
    net.make_and_submit("LENDER-1", VIN, "LIEN_ADD", dict(lien_id="L1", amount=5)); net.seal_block()
    net.make_and_submit("LENDER-1", VIN, "LIEN_RELEASE", dict(lien_id="L1")); net.seal_block()
    with pytest.raises(RuleError, match="already used"):
        net.make_and_submit("LENDER-1", VIN, "LIEN_ADD", dict(lien_id="L1", amount=5))
    with pytest.raises(RuleError, match="positive"):
        net.make_and_submit("LENDER-1", VIN, "LIEN_ADD", dict(lien_id="L2", amount=0))


def test_stolen_vehicle_cannot_be_listed_or_cleared(net):
    owner = export_ready(net)
    net.make_and_submit("POLICE", VIN, "STOLEN_REPORT", dict(report_no="R9")); net.seal_block()
    with pytest.raises(RuleError, match="stolen"):
        net.make_and_submit("EXPORT-CUSTOMS", VIN, "EXPORT_CLEARANCE", dict(destination_country="XX"))
    with pytest.raises(RuleError, match="stolen"):
        net.make_and_submit("SELLER-1", VIN, "EXPORT_LISTING", dict(owner_commitment=owner, destination_country="XX"))
    with pytest.raises(RuleError, match="Already reported"):
        net.make_and_submit("POLICE", VIN, "STOLEN_REPORT", dict(report_no="R10"))
    with pytest.raises(RuleError, match="does not match"):
        net.make_and_submit("POLICE", VIN, "STOLEN_CLEAR", dict(report_no="WRONG"))
    net.make_and_submit("POLICE", VIN, "STOLEN_CLEAR", dict(report_no="R9")); net.seal_block()
    net.make_and_submit("EXPORT-CUSTOMS", VIN, "EXPORT_CLEARANCE", dict(destination_country="XX")); net.seal_block()


def test_forged_seller_rejected(net):
    register(net)
    mallory = net.register_party({"name": "Demo Fraudster"})
    with pytest.raises(RuleError, match="not the registered owner"):
        net.make_and_submit("SELLER-1", VIN, "EXPORT_LISTING", dict(owner_commitment=mallory, destination_country="XX"))


def test_clearance_needs_inspection_listing_and_is_not_duplicable(net):
    owner = register(net)
    with pytest.raises(RuleError, match="No inspection"):
        net.make_and_submit("EXPORT-CUSTOMS", VIN, "EXPORT_CLEARANCE", dict(destination_country="XX"))
    net.make_and_submit("INSPECTOR-1", VIN, "INSPECTION", dict(result="fail", odometer_km=100)); net.seal_block()
    with pytest.raises(RuleError, match="inspection failed"):
        net.make_and_submit("EXPORT-CUSTOMS", VIN, "EXPORT_CLEARANCE", dict(destination_country="XX"))
    net.make_and_submit("INSPECTOR-1", VIN, "INSPECTION", dict(result="pass", odometer_km=200)); net.seal_block()
    with pytest.raises(RuleError, match="No export listing"):
        net.make_and_submit("EXPORT-CUSTOMS", VIN, "EXPORT_CLEARANCE", dict(destination_country="XX"))
    net.make_and_submit("SELLER-1", VIN, "EXPORT_LISTING", dict(owner_commitment=owner, destination_country="XX")); net.seal_block()
    with pytest.raises(RuleError, match="Destination differs"):
        net.make_and_submit("EXPORT-CUSTOMS", VIN, "EXPORT_CLEARANCE", dict(destination_country="YY"))
    net.make_and_submit("EXPORT-CUSTOMS", VIN, "EXPORT_CLEARANCE", dict(destination_country="XX")); net.seal_block()
    with pytest.raises(RuleError, match="Already export-cleared|duplicate"):
        net.make_and_submit("EXPORT-CUSTOMS", VIN, "EXPORT_CLEARANCE", dict(destination_country="XX"))


def test_odometer_rollback_detected(net):
    register(net)
    net.make_and_submit("INSPECTOR-1", VIN, "INSPECTION", dict(result="pass", odometer_km=90000)); net.seal_block()
    with pytest.raises(RuleError, match="rollback"):
        net.make_and_submit("INSPECTOR-1", VIN, "INSPECTION", dict(result="pass", odometer_km=30000))
    with pytest.raises(RuleError, match="negative"):
        net.make_and_submit("INSPECTOR-1", VIN, "INSPECTION", dict(result="pass", odometer_km=-5))
    with pytest.raises(RuleError, match="'pass' or 'fail'"):
        net.make_and_submit("INSPECTOR-1", VIN, "INSPECTION", dict(result="maybe", odometer_km=95000))


def test_transfer_rules(net):
    owner = register(net)
    new = net.register_party({"name": "Demo Owner B"})
    with pytest.raises(RuleError, match="equals current"):
        net.make_and_submit("REGISTRY-1", VIN, "TRANSFER", dict(to_commitment=owner))
    net.make_and_submit("LENDER-1", VIN, "LIEN_ADD", dict(lien_id="L", amount=1)); net.seal_block()
    with pytest.raises(RuleError, match="lien is active"):
        net.make_and_submit("REGISTRY-1", VIN, "TRANSFER", dict(to_commitment=new))
    net.make_and_submit("LENDER-1", VIN, "LIEN_RELEASE", dict(lien_id="L")); net.seal_block()
    net.make_and_submit("REGISTRY-1", VIN, "TRANSFER", dict(to_commitment=new)); net.seal_block()
    assert net.reference().chain.vehicles[VIN].owner_commitment == new


def test_transfer_voids_old_listing(net):
    owner = export_ready(net)
    new = net.register_party({"name": "Demo Owner B"})
    net.make_and_submit("REGISTRY-1", VIN, "TRANSFER", dict(to_commitment=new)); net.seal_block()
    with pytest.raises(RuleError, match="No export listing"):
        net.make_and_submit("EXPORT-CUSTOMS", VIN, "EXPORT_CLEARANCE", dict(destination_country="XX"))


def test_logistics_order_enforced_and_full_journey(net):
    export_ready(net)
    with pytest.raises(RuleError, match="No export clearance"):
        net.make_and_submit("FORWARDER-1", VIN, "LOADED", dict(container_no="C1", vessel="V"))
    net.make_and_submit("EXPORT-CUSTOMS", VIN, "EXPORT_CLEARANCE", dict(destination_country="XX")); net.seal_block()
    with pytest.raises(RuleError, match="never loaded"):
        net.make_and_submit("DEST-PORT", VIN, "ARRIVED", dict(port="Port X"))
    net.make_and_submit("FORWARDER-1", VIN, "LOADED", dict(container_no="C1", vessel="V")); net.seal_block()
    with pytest.raises(RuleError, match="not arrived"):
        net.make_and_submit("IMPORT-CUSTOMS", VIN, "IMPORT_CLEARED", dict(declaration_no="D"))
    net.make_and_submit("DEST-PORT", VIN, "ARRIVED", dict(port="Port X")); net.seal_block()
    net.make_and_submit("IMPORT-CUSTOMS", VIN, "IMPORT_CLEARED", dict(declaration_no="D")); net.seal_block()
    buyer = net.register_party({"name": "Buyer"})
    net.make_and_submit("BUYER-1", VIN, "DELIVERED", dict(buyer_commitment=buyer)); net.seal_block()
    v = net.reference().chain.vehicles[VIN]
    assert v.stage == "DELIVERED" and v.owner_commitment == buyer
    with pytest.raises(RuleError, match="closed"):
        net.make_and_submit("POLICE", VIN, "STOLEN_REPORT", dict(report_no="late"))


def test_relaxed_vin_mode_accepts_any_well_formed_vin(monkeypatch):
    bad_check = "ZZZTESTE0JC000005"
    assert not valid_vin(bad_check)
    monkeypatch.setenv("VINCHAIN_STRICT_VIN", "0")
    assert valid_vin(bad_check)
    assert not valid_vin("ZZZTESTEXJC00000I")        # format rules still apply
