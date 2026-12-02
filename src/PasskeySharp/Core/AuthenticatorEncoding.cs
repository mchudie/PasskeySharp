using System.Buffers.Binary;
using System.Formats.Cbor;
using System.Security.Cryptography;
using System.Text;

namespace PasskeySharp.Core;

internal static class AuthenticatorEncoding
{
    internal static byte[] EncodePublicKey(ECParameters key)
    {
        if (key.Q.X?.Length != 32 || key.Q.Y?.Length != 32)
            throw new CryptographicException("Expected P-256 coordinates.");
        var writer = new CborWriter(CborConformanceMode.Ctap2Canonical);
        writer.WriteStartMap(5);
        writer.WriteInt32(1); writer.WriteInt32(2);   // EC2
        writer.WriteInt32(3); writer.WriteInt32(-7);  // ES256
        writer.WriteInt32(-1); writer.WriteInt32(1);  // P-256
        writer.WriteInt32(-2); writer.WriteByteString(key.Q.X);
        writer.WriteInt32(-3); writer.WriteByteString(key.Q.Y);
        writer.WriteEndMap();
        return writer.Encode();
    }

    internal static byte[] EncodeRsaPublicKey(RSAParameters key)
    {
        var writer = new CborWriter(CborConformanceMode.Ctap2Canonical);
        writer.WriteStartMap(4);
        writer.WriteInt32(1); writer.WriteInt32(3); // RSA
        writer.WriteInt32(3); writer.WriteInt32(PasskeyAlgorithms.Rs256);
        writer.WriteInt32(-1); writer.WriteByteString(key.Modulus!);
        writer.WriteInt32(-2); writer.WriteByteString(key.Exponent!);
        writer.WriteEndMap(); return writer.Encode();
    }

    internal static byte[] EncodeEdPublicKey(byte[] key)
    {
        var writer = new CborWriter(CborConformanceMode.Ctap2Canonical);
        writer.WriteStartMap(4);
        writer.WriteInt32(1); writer.WriteInt32(1); // OKP
        writer.WriteInt32(3); writer.WriteInt32(PasskeyAlgorithms.Ed25519);
        writer.WriteInt32(-1); writer.WriteInt32(6); // Ed25519
        writer.WriteInt32(-2); writer.WriteByteString(key);
        writer.WriteEndMap(); return writer.Encode();
    }

    internal static byte[] AuthenticatorData(string rpId, bool verified, string? credentialId = null, byte[]? publicKey = null, bool backedUp = false)
    {
        var id = credentialId is null ? [] : Validation.CredentialId(credentialId);
        var data = new byte[37 + (credentialId is null ? 0 : 18 + id.Length + publicKey!.Length)];
        SHA256.HashData(Encoding.UTF8.GetBytes(rpId)).CopyTo(data, 0);
        data[32] = (byte)(0x01 | 0x08 | (verified ? 0x04 : 0) | (backedUp ? 0x10 : 0) | (credentialId is null ? 0 : 0x40));
        // counter = 0, AAGUID = 16 zero bytes; BE = 1. No ED flag or attestation signature.
        if (credentialId is not null)
        {
            BinaryPrimitives.WriteUInt16BigEndian(data.AsSpan(53, 2), checked((ushort)id.Length));
            id.CopyTo(data, 55);
            publicKey!.CopyTo(data, 55 + id.Length);
        }
        return data;
    }

    internal static byte[] NoneAttestation(byte[] authenticatorData)
    {
        var writer = new CborWriter(CborConformanceMode.Ctap2Canonical);
        writer.WriteStartMap(3);
        writer.WriteTextString("fmt"); writer.WriteTextString("none");
        writer.WriteTextString("attStmt"); writer.WriteStartMap(0); writer.WriteEndMap();
        writer.WriteTextString("authData"); writer.WriteByteString(authenticatorData);
        writer.WriteEndMap();
        return writer.Encode();
    }
}
