"""Classify a key (family + size/curve) into a verdict.

Verdicts, worst first:
  broken     DSA, RSA < 2048: replace now.
  at-risk    256-bit curves named after the Dec 2026 advisory: P-256, Ed25519,
             Curve25519/X25519, secp256k1, brainpoolP256. Unconfirmed weakness;
             Chrome distrusts P-256 CA keys from 15 Mar 2027; OpenSSH moved its
             ssh-keygen default from Ed25519 to ECDSA P-384 (Dec 2026).
  weak       RSA 2048-3071: below the RSA-3072 floor Let's Encrypt and others now use.
  ok         RSA >= 3072, P-384, P-521, Ed448/X448, brainpool384/512.
  pq         post-quantum or PQ-hybrid (ML-DSA composites).
  unknown    could not parse.
"""
from dataclasses import dataclass

ORDER = ["broken", "at-risk", "weak", "unknown", "ok", "pq"]
RANK = {v: i for i, v in enumerate(ORDER)}

AT_RISK_CURVES = {"P-256", "Ed25519", "Curve25519", "X25519", "secp256k1", "brainpoolP256r1"}
OK_CURVES = {"P-384", "P-521", "Ed448", "X448", "brainpoolP384r1", "brainpoolP512r1"}

ADVICE = {
    "broken": "Replace now: generate ECDSA P-384 (ssh-keygen -t ecdsa -b 384) or RSA-4096, remove the old key.",
    "at-risk": "Plan replacement: ECDSA P-384 today (ssh-keygen -t ecdsa -b 384), ML-DSA hybrid when GitHub accepts it.",
    "weak": "Replace with RSA-4096 or ECDSA P-384.",
    "ok": "No action now; move to ML-DSA hybrid when supported.",
    "pq": "Post-quantum hybrid: nothing to do.",
    "unknown": "Check by hand.",
}


@dataclass
class KeyInfo:
    family: str          # rsa, dsa, ecdsa, eddsa, ecdh, elgamal, pq, unknown
    curve: str = ""      # P-256, Ed25519, ...
    bits: int = 0        # RSA modulus bits / curve size
    hardware: bool = False  # sk-* FIDO keys
    label: str = ""      # human readable, e.g. "ECDSA P-256 (FIDO)"

    @property
    def verdict(self) -> str:
        return classify(self)


def classify(k: KeyInfo) -> str:
    if k.family == "pq":
        return "pq"
    if k.family == "dsa":
        return "broken"
    if k.family in ("rsa", "elgamal"):
        if k.bits <= 0:
            return "unknown"
        if k.bits < 2048:
            return "broken"
        if k.bits < 3072:
            return "weak"
        return "ok"
    if k.family in ("ecdsa", "eddsa", "ecdh"):
        if k.curve in AT_RISK_CURVES:
            return "at-risk"
        if k.curve in OK_CURVES:
            return "ok"
        return "unknown"
    return "unknown"


def worst(verdicts) -> str:
    vs = list(verdicts)
    return min(vs, key=lambda v: RANK[v]) if vs else "ok"
