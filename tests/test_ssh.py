import base64, shutil, struct, subprocess
import pytest
from keyroll.sshkey import parse_ssh_key

HAVE = shutil.which("ssh-keygen") is not None


def gen(tmp_path, t, bits=None):
    p = tmp_path / f"k_{t}_{bits}"
    cmd = ["ssh-keygen", "-q", "-N", "", "-t", t, "-f", str(p), "-C", "me@x"]
    if bits:
        cmd += ["-b", str(bits)]
    subprocess.run(cmd, check=True)
    return pathlib_pub(p).read_text()


def pathlib_pub(p):
    return p.parent / (p.name + ".pub")


@pytest.mark.skipif(not HAVE, reason="no ssh-keygen")
@pytest.mark.parametrize("t,bits,label,verdict", [
    ("ed25519", None, "Ed25519", "at-risk"),
    ("ecdsa", 256, "ECDSA P-256", "at-risk"),
    ("ecdsa", 384, "ECDSA P-384", "ok"),
    ("ecdsa", 521, "ECDSA P-521", "ok"),
    ("rsa", 2048, "RSA-2048", "weak"),
    ("rsa", 3072, "RSA-3072", "ok"),
    ("rsa", 4096, "RSA-4096", "ok"),
])
def test_real_keys(tmp_path, t, bits, label, verdict):
    k = parse_ssh_key(gen(tmp_path, t, bits))
    assert k.label == label
    assert k.verdict == verdict


@pytest.mark.skipif(not HAVE, reason="no ssh-keygen")
def test_authorized_keys_options_and_cert(tmp_path):
    line = gen(tmp_path, "ed25519")
    k = parse_ssh_key('from="10.0.0.1",no-pty ' + line)
    assert k.label == "Ed25519" and k.verdict == "at-risk"
    # sign a user cert with an RSA CA, the cert keeps the user key type
    ca = tmp_path / "ca"
    subprocess.run(["ssh-keygen", "-q", "-N", "", "-t", "rsa", "-b", "3072", "-f", str(ca)], check=True)
    user = tmp_path / "u"
    subprocess.run(["ssh-keygen", "-q", "-N", "", "-t", "rsa", "-b", "2048", "-f", str(user)], check=True)
    subprocess.run(["ssh-keygen", "-q", "-s", str(ca), "-I", "id", str(user) + ".pub"], check=True)
    cert = (tmp_path / "u-cert.pub").read_text()
    k = parse_ssh_key(cert)
    assert k.label == "RSA-2048 (cert)" and k.verdict == "weak"


def _blob(*parts):
    out = b""
    for p in parts:
        out += struct.pack(">I", len(p)) + p
    return base64.b64encode(out).decode()


def test_rsa_1024_broken_and_dsa():
    n = b"\x00" + b"\xff" * 128  # 1024-bit modulus
    k = parse_ssh_key("ssh-rsa " + _blob(b"ssh-rsa", b"\x01\x00\x01", n))
    assert k.label == "RSA-1024" and k.verdict == "broken"
    p = b"\x00" + b"\xc0" * 128
    k = parse_ssh_key("ssh-dss " + _blob(b"ssh-dss", p, b"q", b"g", b"y"))
    assert k.family == "dsa" and k.verdict == "broken"


def test_fido_keys():
    k = parse_ssh_key("sk-ssh-ed25519@openssh.com " + _blob(b"sk-ssh-ed25519@openssh.com", b"x" * 32, b"ssh:"))
    assert k.label == "Ed25519 (FIDO)" and k.hardware and k.verdict == "at-risk"
    k = parse_ssh_key("sk-ecdsa-sha2-nistp256@openssh.com " + _blob(b"sk-ecdsa-sha2-nistp256@openssh.com", b"nistp256", b"\x04" + b"x" * 64, b"ssh:"))
    assert k.label == "ECDSA P-256 (FIDO)" and k.verdict == "at-risk"


def test_pq_and_lying_label_and_garbage():
    k = parse_ssh_key("ssh-mldsa44-ed25519@openssh.com " + _blob(b"ssh-mldsa44-ed25519@openssh.com", b"x"))
    assert k.verdict == "pq"
    # text label says rsa, blob says ed25519: trust the blob
    k = parse_ssh_key("ssh-rsa " + _blob(b"ssh-ed25519", b"x" * 32))
    assert k.label == "Ed25519"
    assert parse_ssh_key("not a key").verdict == "unknown"
    assert parse_ssh_key("ssh-ed25519 !!!!").verdict == "unknown"
