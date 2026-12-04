"""Cryptographic primitives used by VINChain.

Member 2: Magan Jama (Security): hashing, canonical serialisation, Merkle tree,
Ed25519 digital signatures and the off-chain privacy commitment.
"""
from __future__ import annotations

import hashlib
import json
import os
from typing import Any, List

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)


# --------------------------------------------------------------------------- #
# Hashing
# --------------------------------------------------------------------------- #
def canonical(obj: Any) -> bytes:
    """Deterministic JSON encoding (sorted keys, no spaces) so that every node
    hashes / signs exactly the same bytes."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def sha256_hex(data: bytes | str) -> str:
    if isinstance(data, str):
        data = data.encode()
    return hashlib.sha256(data).hexdigest()


def hash_obj(obj: Any) -> str:
    return sha256_hex(canonical(obj))


def merkle_root(hashes: List[str]) -> str:
    """Merkle root of a list of hex hashes (Bitcoin-style: duplicate last node
    when a level has an odd count). Empty list -> hash of empty string."""
    if not hashes:
        return sha256_hex(b"")
    level = list(hashes)
    while len(level) > 1:
        if len(level) % 2:
            level.append(level[-1])
        level = [sha256_hex(level[i] + level[i + 1]) for i in range(0, len(level), 2)]
    return level[0]


def merkle_proof(hashes: List[str], index: int) -> List[dict]:
    """Inclusion proof for hashes[index] (lets a customs officer verify one
    event without downloading the whole block)."""
    proof, level, i = [], list(hashes), index
    while len(level) > 1:
        if len(level) % 2:
            level.append(level[-1])
        sibling = i ^ 1
        proof.append({"hash": level[sibling], "side": "right" if sibling > i else "left"})
        level = [sha256_hex(level[k] + level[k + 1]) for k in range(0, len(level), 2)]
        i //= 2
    return proof


def verify_merkle_proof(leaf: str, proof: List[dict], root: str) -> bool:
    h = leaf
    for step in proof:
        h = sha256_hex(h + step["hash"]) if step["side"] == "right" else sha256_hex(step["hash"] + h)
    return h == root


# --------------------------------------------------------------------------- #
# Digital signatures (Ed25519)
# --------------------------------------------------------------------------- #
class KeyPair:
    def __init__(self, private: Ed25519PrivateKey):
        self._private = private
        self.public_hex = private.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        ).hex()

    @classmethod
    def generate(cls) -> "KeyPair":
        return cls(Ed25519PrivateKey.generate())

    @classmethod
    def load_or_create(cls, path: str) -> "KeyPair":
        if os.path.exists(path):
            with open(path, "rb") as f:
                return cls(serialization.load_pem_private_key(f.read(), password=None))
        kp = cls.generate()
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        with open(path, "wb") as f:
            f.write(
                kp._private.private_bytes(
                    serialization.Encoding.PEM,
                    serialization.PrivateFormat.PKCS8,
                    serialization.NoEncryption(),
                )
            )
        os.chmod(path, 0o600)
        return kp

    def sign(self, message: str) -> str:
        return self._private.sign(message.encode()).hex()


def verify_signature(public_hex: str, message: str, signature_hex: str) -> bool:
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_hex)).verify(
            bytes.fromhex(signature_hex), message.encode()
        )
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


# --------------------------------------------------------------------------- #
# Privacy: salted commitment (personal data stays off-chain)
# --------------------------------------------------------------------------- #
def commit(data: dict, salt: str | None = None) -> tuple[str, str]:
    """Return (commitment, salt). Only the commitment goes on-chain; the
    personal data + salt stay in the off-chain store and can be erased
    (GDPR / PIPEDA 'right to erasure') without touching the ledger."""
    salt = salt or os.urandom(16).hex()
    return sha256_hex(salt + canonical(data).decode()), salt
