"""Independent RP checks using python-fido2, never the PasskeySharp verifier.

Only public ceremony data crosses this JSON-lines channel. No private key or vault password.
"""
import base64
import copy
import importlib.metadata
import json
import os
import sys

from fido2.server import Fido2Server
from fido2.cose import CoseKey
from fido2.attestation.base import AttestationType, NoneAttestation
from fido2.webauthn import PublicKeyCredentialParameters, RegistrationResponse
from cryptography.hazmat.primitives.serialization import load_der_public_key


def receive():
    line = sys.stdin.readline(65537)
    if not line or len(line) > 65536:
        raise ValueError("Missing or oversized public response")
    return json.loads(line)


def emit(value):
    print(json.dumps(value, separators=(",", ":")), flush=True)


algorithm = int(sys.argv[1])
attestation_preference = sys.argv[2] if len(sys.argv) > 2 else "none"
attestation_checks = []


def verify_none(attestation_object, client_data_hash):
    # Explicitly accept None under this RP's policy; Fido2Server otherwise ignores attestation.
    assert attestation_object.fmt == "none"
    result = NoneAttestation().verify(
        attestation_object.att_stmt, attestation_object.auth_data, client_data_hash
    )
    assert result.attestation_type == AttestationType.NONE and result.trust_path == []
    attestation_checks.append("none")


def reject_none(attestation_object, client_data_hash):
    raise ValueError("RP policy requires attestation")


server = Fido2Server(
    {"id": "example.com", "name": "python-fido2 independent RP"},
    attestation=attestation_preference,
    verify_origin=lambda value: value == "https://login.example.com",
    verify_attestation=verify_none,
)
server.allowed_algorithms = [PublicKeyCredentialParameters(type="public-key", alg=algorithm)]
handle = os.urandom(32)
creation, state = server.register_begin(
    {"id": handle, "name": "test-only", "displayName": "Independent verifier"},
    resident_key_requirement="required", user_verification="required",
)
emit(dict(creation))
registration = receive()
attestation = RegistrationResponse.from_dict(registration).response.attestation_object
assert attestation.fmt == "none" and attestation.att_stmt == {}
registered = server.register_complete(state, registration)
assert creation.public_key.attestation == server.attestation == attestation_preference
assert attestation_checks == (["none"] if attestation_preference == "direct" else [])
credential = registered.credential_data
assert credential.aaguid == bytes(16)
assert credential.public_key[3] == algorithm
assert registered.counter == 0 and registered.is_user_verified()
assert registered.is_user_present() and registered.is_backup_eligible() and not registered.is_backed_up()
assert registration["response"]["publicKeyAlgorithm"] == algorithm
spki = load_der_public_key(base64.urlsafe_b64decode(registration["response"]["publicKey"] + "==="))
assert CoseKey.for_alg(algorithm).from_cryptography_key(spki) == credential.public_key

# The same direct request and response fail when RP policy requires attestation.
strict_policy_rejected = False
if attestation_preference == "direct":
    strict_server = Fido2Server(
        server.rp, attestation="direct",
        verify_origin=lambda value: value == "https://login.example.com",
        verify_attestation=reject_none,
    )
    try:
        strict_server.register_complete(state, registration)
    except ValueError as error:
        assert str(error) == "RP policy requires attestation"
        strict_policy_rejected = True
    else:
        raise AssertionError("Accepted none despite RP attestation policy")

request, assertion_state = server.authenticate_begin([credential], user_verification="required")
emit(dict(request))
assertion = receive()
verified = server.authenticate_complete(assertion_state, [credential], assertion)
assert verified.credential_id == credential.credential_id
assert base64.urlsafe_b64decode(assertion["response"]["userHandle"] + "===") == handle

# Confirm rejection independently, so a permissive test server cannot produce a false success.
for mutation in ("signature", "challenge", "origin", "uv", "rp"):
    altered = copy.deepcopy(assertion)
    response = altered["response"]
    if mutation == "signature":
        value = bytearray(base64.urlsafe_b64decode(response["signature"] + "==="))
        value[-1] ^= 1
        response["signature"] = base64.urlsafe_b64encode(value).decode().rstrip("=")
    elif mutation in ("challenge", "origin"):
        value = json.loads(base64.urlsafe_b64decode(response["clientDataJSON"] + "==="))
        value[mutation] = "AAAA" if mutation == "challenge" else "https://evil.example.net"
        response["clientDataJSON"] = base64.urlsafe_b64encode(json.dumps(value).encode()).decode().rstrip("=")
    else:
        value = bytearray(base64.urlsafe_b64decode(response["authenticatorData"] + "==="))
        if mutation == "uv":
            value[32] &= ~4
        else:
            value[0] ^= 1
        response["authenticatorData"] = base64.urlsafe_b64encode(value).decode().rstrip("=")
    try:
        server.authenticate_complete(assertion_state, [credential], altered)
    except ValueError:
        pass
    else:
        raise AssertionError("Accepted mutation: " + mutation)

emit({"verifier": "python-fido2", "version": importlib.metadata.version("fido2"),
      "cryptography": importlib.metadata.version("cryptography"), "algorithm": algorithm,
      "attestationPreference": attestation_preference, "attestationFormat": attestation.fmt,
      "attestationChecks": len(attestation_checks), "strictPolicyRejected": strict_policy_rejected,
      "registration": True, "authentication": True, "negativeChecks": 5, "passed": True})
