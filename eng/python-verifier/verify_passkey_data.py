"""Independent reader of PUBLIC SYNTHETIC v1 vectors; never use these keys for accounts.

Run with the repository's locked uv environment. Does not depend on PasskeySharp.
"""

import base64
import json
import sys
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from fido2 import cbor


def b64(text):
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def unprotect(text, password, external):
    prefix = text[:5]
    header, sealed = cbor.decode(b64(text[5:]))
    fields = cbor.decode(header)
    assert fields[0] == 1
    if prefix == "pskp:":
        version, suite, memory, passes, lanes, salt = fields
        assert suite == 1
        key = Argon2id(salt=salt, length=32, iterations=passes, lanes=lanes, memory_cost=memory).derive(password.encode("utf-8"))
    else:
        version, suite, salt = fields
        assert prefix == "pskk:" and suite == 2
        key = HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=b"PasskeySharp.PasskeyData.Key.v1").derive(external)
    aad = b"PasskeySharp.PasskeyData.Protection.v1\0" + prefix.encode("ascii") + header
    return AESGCM(key).decrypt(sealed[:12], sealed[12:], aad)


path = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).resolve().parents[2] / "tests/PasskeySharp.Core.Tests/TestData/passkey-data-v1.json"
vectors = json.loads(path.read_text(encoding="utf-8-sig"))
for vector in vectors["vectors"]:
    core = b64(vector["plain"][5:])
    assert vector["plain"].startswith("psku:")
    assert core == unprotect(vector["password"], vectors["password"], b64(vectors["key"]))
    assert core == unprotect(vector["externalKey"], vectors["password"], b64(vectors["key"]))
    version, credential_id, rp_id, handle, name, display, flags, algorithm, pkcs8 = cbor.decode(core)
    assert version == 1 and algorithm in (-7, -257, -8) and flags == 1
    assert credential_id == b64(vector["credentialId"]) and rp_id == "example.com" and len(handle) == 32
    key = serialization.load_der_private_key(pkcs8, password=None)
    spki = key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    assert spki == b64(vector["spki"])
print(json.dumps({"vectors": len(vectors["vectors"]), "forms": 3, "independent_python_core_and_aead": True, "public_key_identity": True}))
