# VINChain - Blockchain ledger for exported used vehicles

Final project (Fall 2026): a **permissioned consortium blockchain** that tracks a used
vehicle (by VIN) from a Canadian seller to an overseas buyer, so that stolen or
lien-encumbered vehicles can no longer be exported on forged or duplicated paperwork.
It implements the use case from our research proposal.

> Group members: Suril Shah (100972725) and Magan Jama (100981733)

## VIN handling
Any real North-American VIN is accepted (17 characters, no I/O/Q, valid ISO 3779 check digit). For vehicles from other markets that have no check digit, run with `VINCHAIN_STRICT_VIN=0` to check the format only.

## Data and privacy notice
All demo data is fictional: the VINs use the made-up prefix `ZZZ`, the people, addresses, companies
and agencies are invented, and the destination country code `XX` is a reserved placeholder.
The VIN validator implements the real ISO 3779 check digit, so genuine VINs are accepted by the
code, but do **not** enter real VINs or real personal data into this prototype. Personal data
never goes on-chain anyway (only salted hashes), and the off-chain demo store can be erased.

## Quick start

```bash
pip install -r requirements.txt
python app.py                                            # http://127.0.0.1:5000
python -m pytest -q                                      # 59 tests
```

In the UI press **Load demo scenario** on the Dashboard, then explore the other tabs.
Data (chain, keys, off-chain records) is stored in `./data` (delete it or press *Reset ledger* to start clean).

## How it maps to the proposal

| Proposal section | Where it is implemented |
|---|---|
| 1. Use case: VIN lifecycle, signed events, liens, stolen, inspection, export, loading, arrival | `vinchain/rules.py` (13 event types + state machine), `vinchain/demo.py` |
| 2. Why blockchain: many distrusting writers, immutable history, non-repudiation | `chain.py` (hash links, Merkle roots), `crypto.py` (Ed25519 signatures), Security lab tab |
| 4. Incentives: lenders/insurers/customs benefit | Verify tab: lien / stolen / clean-title verdict + export-readiness checklist |
| 6. Risks: lost keys, colluding validators, bad data | Quorum > 2/3, tamper detection, rejected-submission audit log |
| 6. Risk: personal data on shared ledger | `crypto.commit` + off-chain store: only salted hashes on-chain, **right-to-erasure** button |
| 8. Private consortium chain, PoA/BFT | Genesis lists known orgs + 4 validators; round-robin proposer; > 2/3 endorsements (`chain.py`, `network.py`) |
| 8. Optional public anchoring | `Blockchain.anchor()` / Security lab: hash-only digest publishable on a public chain |
| 9. Innovations: privacy-preserving verification, scalable consensus, interoperability/identity | Salted commitments (ZK-proof stand-in), PoA with view-change and offline tolerance, VIN (ISO 3779) check-digit schema + per-org public keys |

## Architecture

```
app.py                Flask REST API + single-page UI (templates/, static/)
vinchain/crypto.py    SHA-256, canonical JSON, Merkle tree + proofs, Ed25519, commitments
vinchain/models.py    Org, Event (signed transaction), Block
vinchain/rules.py     VIN validation, role permissions, vehicle state machine (business rules)
vinchain/chain.py     Blockchain: genesis, block validation, PoA/BFT quorum, fork choice, queries
vinchain/network.py   4 validator nodes, mempool, sealing, tamper/heal, persistence, off-chain store
vinchain/demo.py      Scripted scenario: honest export + lien fraud + stolen-vehicle fraud
tests/                59 pytest tests (crypto, rules, chain, network, API)
```

**Event flow:** an organisation signs an event with its private key -> validators check
signature, role, replay, and the business rules against the replayed vehicle state ->
event waits in the mempool -> the round-robin proposer builds a block (Merkle root of
event ids, hash-linked to the previous block) -> every other validator independently
re-validates and endorses -> with > 2/3 endorsements the block is appended on every node.

**Key rules (what stops the fraud):**
- Export clearance is refused if the vehicle has an **active lien**, a **stolen report**, no **passed inspection**, no listing by the **registered owner**, or was **already cleared**.
- Only the lender that created a lien can release it; only the role named for an event type may sign it (e.g. only EXPORT-CUSTOMS signs `EXPORT_CLEARANCE`).
- Inspection odometer can never decrease (rollback detection); VINs need a valid check digit; events cannot be replayed.

## Security concepts demonstrated 
SHA-256 block hashing - Merkle trees and inclusion proofs - Ed25519 digital signatures
(events and block endorsements) - tamper evidence - replay protection - salted commitments
for privacy - BFT-style quorum - public hash anchoring.

> Simplification: for the demo, one process holds every organisation's private key
> (`data/keys/*.pem`) so the UI can "act as" any organisation. In production each
> organisation signs on its own machine and nodes run on separate servers; the validation
> logic is identical.

## Testing 
`python -m pytest -q` -> 59 tests including edge cases: invalid/duplicate VINs, forged
signatures, wrong role, replayed events, lien/stolen/odometer rules, tampered
events/headers/links/removed blocks, re-hashed blocks without validator signatures,
duplicated endorsements, non-validator endorsements, offline validators (1 offline = ok,
2 offline = consensus fails without losing events), offline proposer skipping,
corrupted node isolation + healing, corrupted chain file on disk, persistence,
right-to-erasure, and the REST API.

## Team split (for GitHub contributions)

| Member | Files |
|---|---|
| Suril Shah | `vinchain/chain.py`, `vinchain/rules.py`, `vinchain/network.py`, `app.py`, `templates/index.html`, `tests/test_chain.py`, `tests/test_rules.py`, `tests/test_network.py` | .gitignore | requirements.txt
| Magan Jama | `vinchain/crypto.py`, `vinchain/models.py`, `vinchain/demo.py`, `static/app.js`, `static/style.css`, `tests/conftest.py`, `tests/test_crypto.py`, `tests/test_api.py` | pytest.ini

## References
- Nakamoto, S. (2008). Bitcoin: A Peer-to-Peer Electronic Cash System (hash-linked blocks, Merkle trees).
- Castro, M. & Liskov, B. (1999). Practical Byzantine Fault Tolerance (>2/3 quorum).
- De Angelis et al. (2018). PBFT vs Proof-of-Authority: applying the CAP theorem to permissioned blockchain.
- Bernstein et al. (2012). High-speed high-security signatures (Ed25519); RFC 8032.
- ISO 3779 - Vehicle Identification Number structure and check digit (North American rule, 49 CFR 565).
- Python `cryptography` library (Ed25519), Flask web framework, pytest.
