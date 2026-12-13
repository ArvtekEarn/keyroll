import base64
import pytest
from keyroll.pgp import parse_pgp_public_key

P256 = bytes.fromhex("2A8648CE3D030107")
ED_LEGACY = bytes.fromhex("2B06010401DA470F01")
CV25519 = bytes.fromhex("2B060104019755010501")


def packet(body, tag=6, new=True):
    if new:
        assert len(body) < 192
        return base64.b64encode(bytes([0xC0 | tag, len(body)]) + body).decode()
    return base64.b64encode(bytes([0x80 | (tag << 2) | 1]) + len(body).to_bytes(2, "big") + body).decode()


def v4(algo, fields):
    return bytes([4]) + b"\x5f\x00\x00\x00" + bytes([algo]) + fields


def ec(oid):
    return bytes([len(oid)]) + oid + b"\x01\x07" + b"\x40" + b"x" * 32


@pytest.mark.parametrize("algo,fields,label,verdict", [
    (19, ec(P256), "ECDSA P-256", "at-risk"),
    (22, ec(ED_LEGACY), "EdDSA Ed25519", "at-risk"),
    (18, ec(CV25519), "ECDH Curve25519", "at-risk"),
    (19, ec(bytes.fromhex("2B81040022")), "ECDSA P-384", "ok"),
    (27, b"x" * 32, "Ed25519", "at-risk"),
    (28, b"x" * 57, "Ed448", "ok"),
    (17, b"\x04\x00" + b"x" * 128, "DSA", "broken"),
    (30, b"x" * 40, "PQ algo 30", "pq"),
])
def test_algos(algo, fields, label, verdict):
    k = parse_pgp_public_key(packet(v4(algo, fields)))
    assert k.label == label and k.verdict == verdict


def test_rsa_sizes_old_format_and_v6():
    rsa4096 = v4(1, b"\x10\x00" + b"x" * 20)
    k = parse_pgp_public_key(packet(rsa4096, new=False))
    assert k.label == "RSA-4096" and k.verdict == "ok"
    rsa2048 = v4(1, b"\x08\x00" + b"x" * 20)
    assert parse_pgp_public_key(packet(rsa2048)).verdict == "weak"
    v6 = bytes([6]) + b"\x5f\x00\x00\x00" + bytes([27]) + b"\x00\x00\x00\x20" + b"x" * 32
    assert parse_pgp_public_key(packet(v6)).label == "Ed25519"


def test_real_github_rsa_key_prefix():
    # first bytes of a real GitHub gpg_keys public_key (RSA-2048 primary, 2010s)
    k = parse_pgp_public_key("xsBNBEulUEQBCACrXEcqN469za1Ef5hSfCEF4onmsohAkbtPM8eB/xErKz7R+vd1pyi/wDWlvTa2b33G")
    assert k.family == "rsa" and k.bits == 2048


def test_garbage():
    assert parse_pgp_public_key("").verdict == "unknown"
    assert parse_pgp_public_key("AAAA").verdict == "unknown"
