using System.Collections.ObjectModel;

namespace PasskeySharp.Core;

/// <summary>Low-level trusted-client input. Prefer PasskeySharp.WebAuthn for standard options JSON.</summary>
public sealed class MakeCredentialRequest
{
    private readonly byte[] _clientDataHash;
    /// <summary>Copies and validates trusted-client inputs; no network or Origin authenticity validation is performed here.</summary>
    public MakeCredentialRequest(string rpId, string rpName, PasskeyUser user, ReadOnlySpan<byte> clientDataHash,
        string clientOrigin, IEnumerable<int> algorithms, IEnumerable<string>? excludeCredentialIds = null,
        UserVerificationRequirement userVerification = UserVerificationRequirement.Preferred)
    {
        Validation.RpId(rpId);
        Validation.DisplayText(rpName);
        ArgumentNullException.ThrowIfNull(user);
        Validation.Hash(clientDataHash);
        Validation.DisplayText(clientOrigin);
        Validation.Verification(userVerification);
        ArgumentNullException.ThrowIfNull(algorithms);
        var values = algorithms.Take(65).ToArray();
        if (values.Length is < 1 or > 64)
            throw new PasskeyException(PasskeyError.InvalidRequest, "Expected 1 to 64 algorithms.");
        RpId = rpId;
        RpName = rpName;
        User = user;
        _clientDataHash = clientDataHash.ToArray();
        ClientOrigin = clientOrigin;
        Algorithms = Array.AsReadOnly(values);
        ExcludeCredentialIds = Validation.CredentialIds(excludeCredentialIds);
        UserVerification = userVerification;
    }

    /// <summary>The canonical ASCII RP ID that scopes the credential.</summary>
    public string RpId { get; }
    /// <summary>Untrusted display text supplied by the RP.</summary>
    public string RpName { get; }
    /// <summary>The account to which the new credential is bound.</summary>
    public PasskeyUser User { get; }
    /// <summary>A copy of the SHA-256 digest of the exact clientDataJSON bytes.</summary>
    public byte[] ClientDataHash => (byte[])_clientDataHash.Clone();
    /// <summary>Trusted-client display context; this low-level API cannot prove its provenance.</summary>
    public string ClientOrigin { get; }
    /// <summary>RP-offered COSE algorithms, in preference order.</summary>
    public ReadOnlyCollection<int> Algorithms { get; }
    /// <summary>Canonical base64url IDs whose same-RP presence must prevent creation.</summary>
    public ReadOnlyCollection<string> ExcludeCredentialIds { get; }
    /// <summary>The effective local verification preference.</summary>
    public UserVerificationRequirement UserVerification { get; }
}

/// <summary>Low-level trusted-client input; the credential must still be bound to the requested RP.</summary>
public sealed class GetAssertionRequest
{
    private readonly byte[] _clientDataHash;
    /// <summary>Copies and validates trusted-client assertion inputs.</summary>
    public GetAssertionRequest(string rpId, ReadOnlySpan<byte> clientDataHash, string clientOrigin,
        IEnumerable<string>? allowCredentialIds = null,
        UserVerificationRequirement userVerification = UserVerificationRequirement.Preferred)
    {
        Validation.RpId(rpId);
        Validation.Hash(clientDataHash);
        Validation.DisplayText(clientOrigin);
        Validation.Verification(userVerification);
        RpId = rpId;
        _clientDataHash = clientDataHash.ToArray();
        ClientOrigin = clientOrigin;
        AllowCredentialIds = Validation.CredentialIds(allowCredentialIds);
        UserVerification = userVerification;
    }

    /// <summary>The canonical ASCII RP ID that scopes the credential.</summary>
    public string RpId { get; }
    /// <summary>A copy of the SHA-256 digest of the exact clientDataJSON bytes.</summary>
    public byte[] ClientDataHash => (byte[])_clientDataHash.Clone();
    /// <summary>Trusted-client display context; this low-level API cannot prove its provenance.</summary>
    public string ClientOrigin { get; }
    /// <summary>Canonical base64url IDs acceptable to the RP; empty permits discoverable selection only.</summary>
    public ReadOnlyCollection<string> AllowCredentialIds { get; }
    /// <summary>The effective local verification preference.</summary>
    public UserVerificationRequirement UserVerification { get; }
}

/// <summary>Public registration output. All binary getters return copies.</summary>
public sealed class RegistrationResult
{
    private readonly byte[] _attestation;
    private readonly byte[] _authenticatorData;
    private readonly byte[] _publicKeySpki;
    internal RegistrationResult(string credentialId, byte[] attestation, byte[] authenticatorData, byte[] publicKeySpki, int algorithm = PasskeyAlgorithms.Es256)
    {
        CredentialId = credentialId;
        _attestation = attestation;
        _authenticatorData = authenticatorData;
        _publicKeySpki = publicKeySpki;
        PublicKeyAlgorithm = algorithm;
    }
    /// <summary>A copy of the same authenticator data contained in AttestationObject.</summary>
    public byte[] AuthenticatorData => (byte[])_authenticatorData.Clone();
    /// <summary>A copy of the DER SubjectPublicKeyInfo encoding of the public key, never PKCS#8 private data.</summary>
    public byte[] PublicKeySpki => (byte[])_publicKeySpki.Clone();
    /// <summary>The COSE algorithm identifier negotiated for the credential.</summary>
    public int PublicKeyAlgorithm { get; }
    /// <summary>The canonical unpadded base64url credential ID.</summary>
    public string CredentialId { get; }
    /// <summary>A copy of the CBOR none-attestation object.</summary>
    public byte[] AttestationObject => (byte[])_attestation.Clone();
}

/// <summary>Public assertion output; contains no private key material.</summary>
public sealed class AssertionResult
{
    private readonly byte[] _authenticatorData;
    private readonly byte[] _signature;
    private readonly byte[] _userHandle;
    internal AssertionResult(string credentialId, byte[] authenticatorData, byte[] signature, byte[] userHandle)
    {
        CredentialId = credentialId;
        _authenticatorData = authenticatorData;
        _signature = signature;
        _userHandle = userHandle;
    }
    /// <summary>The canonical unpadded base64url credential ID.</summary>
    public string CredentialId { get; }
    /// <summary>A copy of the encoded authenticator data.</summary>
    public byte[] AuthenticatorData => (byte[])_authenticatorData.Clone();
    /// <summary>A copy of the signature in the negotiated algorithm's WebAuthn format.</summary>
    public byte[] Signature => (byte[])_signature.Clone();
    /// <summary>A copy of the RP-assigned opaque account handle.</summary>
    public byte[] UserHandle => (byte[])_userHandle.Clone();
}
