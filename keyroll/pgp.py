"""Read the algorithm and size of an OpenPGP public key packet (RFC 9580, v4/v5/v6)
as GitHub returns it in /users/{u}/gpg_keys ("public_key": base64 packet)."""
import base64

from .policy import KeyInfo

OIDS = {
    bytes.fromhex("2A8648CE3D030107"): "P-256",
    bytes.fromhex("2B81040022"): "P-384",
    bytes.fromhex("2B81040023"): "P-521",
    bytes.fromhex("2B06010401DA470F01"): "Ed25519",
    bytes.fromhex("2B060104019755010501"): "Curve25519",
    bytes.fromhex("2B8104000A"): "secp256k1",
    bytes.fromhex("2B2403030208010107"): "brainpoolP256r1",
    bytes.fromhex("2B240303020801010B"): "brainpoolP384r1",
    bytes.fromhex("2B240303020801010D"): "brainpoolP512r1",
    bytes.fromhex("2B6570"): "Ed25519",   # 1.3.101.112 (some implementations)
    bytes.fromhex("2B656E"): "X25519",
}

PQ_ALGOS = set(range(30, 37))  # ML-DSA / SLH-DSA / ML-KEM composites (draft-ietf-openpgp-pqc)


def _packet_body(data: bytes) -> bytes:
    b = data[0]
    if not b & 0x80:
        raise ValueError("not a packet")
    if b & 0x40:  # new format
        l0 = data[1]
        if l0 < 192:
            return data[2:2 + l0]
        if l0 < 224:
            n = ((l0 - 192) << 8) + data[2] + 192
            return data[3:3 + n]
        if l0 == 255:
            n = int.from_bytes(data[2:6], "big")
            return data[6:6 + n]
        raise ValueError("partial length")
    lt = b & 3
    if lt == 0:
        return data[2:2 + data[1]]
    if lt == 1:
        return data[3:3 + int.from_bytes(data[1:3], "big")]
    if lt == 2:
        return data[5:5 + int.from_bytes(data[1:5], "big")]
    return data[1:]


def parse_pgp_public_key(b64: str) -> KeyInfo:
    try:
        data = base64.b64decode(b64 + "=" * (-len(b64) % 4))
        body = _packet_body(data)
        ver = body[0]
        if ver not in (3, 4, 5, 6):
            return KeyInfo("unknown", label=f"OpenPGP v{ver}")
        if ver == 3:
            algo, off = body[7], 8
        else:
            algo, off = body[5], 6
            if ver in (5, 6):
                off += 4
        f = body[off:]
        if algo in (1, 2, 3):
            bits = int.from_bytes(f[0:2], "big")
            return KeyInfo("rsa", "", bits, label=f"RSA-{bits}")
        if algo == 17:
            return KeyInfo("dsa", "", int.from_bytes(f[0:2], "big"), label="DSA")
        if algo in (16, 20):
            bits = int.from_bytes(f[0:2], "big")
            return KeyInfo("elgamal", "", bits, label=f"Elgamal-{bits}")
        if algo in (18, 19, 22):
            oid = f[1:1 + f[0]]
            curve = OIDS.get(oid, "OID " + oid.hex())
            fam = {18: "ecdh", 19: "ecdsa", 22: "eddsa"}[algo]
            name = {18: "ECDH", 19: "ECDSA", 22: "EdDSA"}[algo]
            return KeyInfo(fam, curve, 0, label=f"{name} {curve}")
        if algo == 25:
            return KeyInfo("ecdh", "X25519", 256, label="X25519")
        if algo == 26:
            return KeyInfo("ecdh", "X448", 448, label="X448")
        if algo == 27:
            return KeyInfo("eddsa", "Ed25519", 256, label="Ed25519")
        if algo == 28:
            return KeyInfo("eddsa", "Ed448", 448, label="Ed448")
        if algo in PQ_ALGOS:
            return KeyInfo("pq", label=f"PQ algo {algo}")
        return KeyInfo("unknown", label=f"algo {algo}")
    except Exception:
        return KeyInfo("unknown", label="unparsed")
