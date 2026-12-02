using System.Buffers.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using PasskeySharp.Core;

namespace PasskeySharp.WebAuthn;

/// <summary>Ready-to-submit standard WebAuthn registration JSON. The caller owns HTTP/session handling.</summary>
public sealed class WebAuthnRegistrationResponse
{
    internal WebAuthnRegistrationResponse(RegistrationResult result, byte[] clientData, bool credProps)
    {
        Id = result.CredentialId;
        Response = new RegistrationResponseData(Base64Url.EncodeToString(clientData), Base64Url.EncodeToString(result.AttestationObject),
            Base64Url.EncodeToString(result.AuthenticatorData), Base64Url.EncodeToString(result.PublicKeySpki), result.PublicKeyAlgorithm);
        ClientExtensionResults = JsonSerializer.SerializeToElement(credProps
            ? new Dictionary<string, object> { ["credProps"] = new { rk = true } } : []);
    }
    /// <summary>Canonical unpadded base64url credential ID.</summary>
    [JsonPropertyName("id")] public string Id { get; }
    /// <summary>The binary credential ID represented as unpadded base64url.</summary>
    [JsonPropertyName("rawId")] public string RawId => Id;
    /// <summary>The public-key credential type.</summary>
    [JsonPropertyName("type")] public string Type => "public-key";
    /// <summary>The logical local platform attachment; this does not install an OS provider.</summary>
    [JsonPropertyName("authenticatorAttachment")] public string AuthenticatorAttachment => "platform";
    /// <summary>The ceremony-specific response data.</summary>
    [JsonPropertyName("response")] public RegistrationResponseData Response { get; }
    /// <summary>Only extension outputs actually implemented and produced for this request.</summary>
    [JsonPropertyName("clientExtensionResults")] public JsonElement ClientExtensionResults { get; }
    /// <summary>Serializes a ready-to-submit WebAuthn response without private key material.</summary>
    public string ToJson() => JsonSerializer.Serialize(this);
}

/// <summary>The standard WebAuthn Level 3 registration response data; binary values use base64url.</summary>
public sealed class RegistrationResponseData
{
    internal RegistrationResponseData(string clientDataJson, string attestationObject, string authenticatorData, string publicKey, int publicKeyAlgorithm)
    {
        ClientDataJson = clientDataJson;
        AttestationObject = attestationObject;
        AuthenticatorData = authenticatorData;
        PublicKey = publicKey;
        PublicKeyAlgorithm = publicKeyAlgorithm;
    }
    /// <summary>The exact serialized client data whose hash was used by the authenticator, encoded as base64url.</summary>
    [JsonPropertyName("clientDataJSON")] public string ClientDataJson { get; }
    /// <summary>The CBOR none-attestation object, encoded as base64url.</summary>
    [JsonPropertyName("attestationObject")] public string AttestationObject { get; }
    /// <summary>The encoded authenticator data, represented as base64url.</summary>
    [JsonPropertyName("authenticatorData")] public string AuthenticatorData { get; }
    /// <summary>The DER SubjectPublicKeyInfo public key, encoded as base64url; never private key data.</summary>
    [JsonPropertyName("publicKey")] public string PublicKey { get; }
    /// <summary>The negotiated COSE algorithm identifier.</summary>
    [JsonPropertyName("publicKeyAlgorithm")] public int PublicKeyAlgorithm { get; }
    /// <summary>Transport hints for this logical in-process authenticator.</summary>
    [JsonPropertyName("transports")] public IReadOnlyList<string> Transports { get; } = Array.AsReadOnly(new[] { "internal" });
}

/// <summary>Ready-to-submit standard WebAuthn assertion JSON.</summary>
public sealed class WebAuthnAuthenticationResponse
{
    internal WebAuthnAuthenticationResponse(AssertionResult result, byte[] clientData)
    {
        Id = result.CredentialId;
        Response = new AuthenticationResponseData(Base64Url.EncodeToString(clientData), Base64Url.EncodeToString(result.AuthenticatorData),
            Base64Url.EncodeToString(result.Signature), Base64Url.EncodeToString(result.UserHandle));
    }
    /// <summary>Canonical unpadded base64url credential ID.</summary>
    [JsonPropertyName("id")] public string Id { get; }
    /// <summary>The binary credential ID represented as unpadded base64url.</summary>
    [JsonPropertyName("rawId")] public string RawId => Id;
    /// <summary>The public-key credential type.</summary>
    [JsonPropertyName("type")] public string Type => "public-key";
    /// <summary>The logical local platform attachment; this does not install an OS provider.</summary>
    [JsonPropertyName("authenticatorAttachment")] public string AuthenticatorAttachment => "platform";
    /// <summary>The ceremony-specific response data.</summary>
    [JsonPropertyName("response")] public AuthenticationResponseData Response { get; }
    /// <summary>Only extension outputs actually implemented and produced for this request.</summary>
    [JsonPropertyName("clientExtensionResults")] public JsonElement ClientExtensionResults { get; } = JsonSerializer.SerializeToElement(new { });
    /// <summary>Serializes a ready-to-submit WebAuthn response without private key material.</summary>
    public string ToJson() => JsonSerializer.Serialize(this);
}

/// <summary>The standard WebAuthn assertion response data; binary values use base64url.</summary>
public sealed class AuthenticationResponseData
{
    internal AuthenticationResponseData(string clientDataJson, string authenticatorData, string signature, string userHandle)
    {
        ClientDataJson = clientDataJson;
        AuthenticatorData = authenticatorData;
        Signature = signature;
        UserHandle = userHandle;
    }
    /// <summary>The exact serialized client data whose hash was used by the authenticator, encoded as base64url.</summary>
    [JsonPropertyName("clientDataJSON")] public string ClientDataJson { get; }
    /// <summary>The encoded authenticator data, represented as base64url.</summary>
    [JsonPropertyName("authenticatorData")] public string AuthenticatorData { get; }
    /// <summary>The negotiated algorithm's signature bytes, encoded as base64url.</summary>
    [JsonPropertyName("signature")] public string Signature { get; }
    /// <summary>The RP-assigned opaque user handle, encoded as base64url.</summary>
    [JsonPropertyName("userHandle")] public string UserHandle { get; }
}
