# Member 2: Magan Jama

import pytest
from vinchain.network import Network
from vinchain.rules import make_vin

VIN = make_vin("ZZZTESTDJC000004")


@pytest.fixture
def net(tmp_path):
    return Network(str(tmp_path))


@pytest.fixture
def vin():
    return VIN


def register(net, vin=VIN, seal=True):
    owner = net.register_party({"name": "Demo Owner A"})
    net.make_and_submit("REGISTRY-1", vin, "REGISTER",
                        dict(owner_commitment=owner, make="Acme", model="Sedan", year=2019))
    if seal:
        net.seal_block()
    return owner


def export_ready(net, vin=VIN):
    """Registered, listed by owner, inspected - ready for EXPORT-CUSTOMS clearance."""
    owner = register(net, vin, seal=False)
    net.make_and_submit("SELLER-1", vin, "EXPORT_LISTING", dict(owner_commitment=owner, destination_country="XX"))
    net.make_and_submit("INSPECTOR-1", vin, "INSPECTION", dict(result="pass", odometer_km=40000))
    net.seal_block()
    return owner
