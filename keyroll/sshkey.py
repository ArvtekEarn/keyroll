"""Parse OpenSSH public key lines ("ssh-ed25519 AAAA... comment")."""
import base64
import struct

from .policy import KeyInfo

_ECDSA = {"nistp256": ("P-256", 256), "nistp384": ("P-384", 384), "nistp521": ("P-521", 521)}


def _read_string(blob: bytes, off: int):
    if off + 4 > len(blob):
        raise ValueError("truncated")
    (n,) = struct.unpack(">I", blob[off:off + 4])
    off += 4
    if off + n > len(blob):
        raise ValueError("truncated")
    return blob[off:off + n], off + n


def _mpint_bits(b: bytes) -> int:
    b = b.lstrip(b"\x00")
    return (len(b) - 1) * 8 + b[0].bit_length() if b else 0


def parse_ssh_key(line: str) -> KeyInfo:
    """Return KeyInfo for one authorized_keys/GitHub-style line. Options before
    the key type (authorized_keys) are skipped."""
    parts = line.strip().split()
    idx = next((i for i, p in enumerate(parts) if _looks_like_type(p)), None)
    if idx is None or idx + 1 >= len(parts):
        return KeyInfo("unknown", label="unparsed")
    ktype, b64 = parts[idx], parts[idx + 1]
    try:
        blob = base64.b64decode(b64 + "=" * (-len(b64) % 4), validate=False)
        inner, off = _read_string(blob, 0)
        inner = inner.decode("ascii", "replace")
    except Exception:
        return KeyInfo("unknown", label=ktype)
    # The type inside the blob is authoritative (the text label can lie).
    t = inner
    cert = "-cert-v01@openssh.com" in t
    base = t.replace("-cert-v01@openssh.com", "").replace("@openssh.com", "")
    hw = base.startswith("sk-")
    suffix = " (FIDO)" if hw else ""
    suffix += " (cert)" if cert else ""
    try:
        if "mldsa" in base or "ml-dsa" in base:
            return KeyInfo("pq", label=f"{t}{suffix}", hardware=hw)
        if base in ("ssh-ed25519", "sk-ssh-ed25519"):
            return KeyInfo("eddsa", "Ed25519", 256, hw, "Ed25519" + suffix)
        if base == "ssh-ed448":
            return KeyInfo("eddsa", "Ed448", 448, hw, "Ed448" + suffix)
        if base.startswith("ecdsa-sha2-") or base.startswith("sk-ecdsa-sha2-"):
            nist = base.rsplit("-", 1)[-1]
            curve, bits = _ECDSA.get(nist, (nist, 0))
            return KeyInfo("ecdsa", curve, bits, hw, f"ECDSA {curve}" + suffix)
        if base == "ssh-rsa":
            if cert:
                _, off = _read_string(blob, off)  # nonce
            e, off = _read_string(blob, off)
            n, off = _read_string(blob, off)
            bits = _mpint_bits(n)
            return KeyInfo("rsa", "", bits, hw, f"RSA-{bits}" + suffix)
        if base == "ssh-dss":
            if cert:
                _, off = _read_string(blob, off)
            p, off = _read_string(blob, off)
            return KeyInfo("dsa", "", _mpint_bits(p), hw, "DSA" + suffix)
    except Exception:
        pass
    return KeyInfo("unknown", label=t)


def _looks_like_type(p: str) -> bool:
    return (p.startswith(("ssh-", "ecdsa-sha2-", "sk-")) and len(p) < 80) or "mldsa" in p
