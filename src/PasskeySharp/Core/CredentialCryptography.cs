using System.Formats.Asn1;
using System.Security.Cryptography;
using Ed25519 = Org.BouncyCastle.Math.EC.Rfc8032.Ed25519;

namespace PasskeySharp.Core;

internal static class CredentialCryptography
{
    internal sealed record Material(byte[] PrivateKey, byte[] Cose, byte[] Spki);
    private static ReadOnlySpan<byte> KeyCheck => "PasskeySharp key consistency v1"u8;

    internal static Material Generate(int algorithm)
    {
        switch (algorithm)
        {
            case PasskeyAlgorithms.Es256:
                using (var key = ECDsa.Create(ECCurve.NamedCurves.nistP256))
                    return new(key.ExportPkcs8PrivateKey(), AuthenticatorEncoding.EncodePublicKey(key.ExportParameters(false)), key.ExportSubjectPublicKeyInfo());
            case PasskeyAlgorithms.Rs256:
                using (var key = RSA.Create(2048))
                    return new(key.ExportPkcs8PrivateKey(), AuthenticatorEncoding.EncodeRsaPublicKey(key.ExportParameters(false)), key.ExportSubjectPublicKeyInfo());
            case PasskeyAlgorithms.Ed25519:
                var seed = RandomNumberGenerator.GetBytes(32);
                try
                {
                    var publicKey = new byte[32];
                    Ed25519.GeneratePublicKey(seed, 0, publicKey, 0);
                    var inner = new AsnWriter(AsnEncodingRules.DER); inner.WriteOctetString(seed);
                    var writer = new AsnWriter(AsnEncodingRules.DER);
                    writer.PushSequence(); writer.WriteInteger(0); WriteEdAlgorithm(writer);
                    var encodedSeed = inner.Encode();
                    try { writer.WriteOctetString(encodedSeed); return new(WriterEncode(writer), AuthenticatorEncoding.EncodeEdPublicKey(publicKey), EdSpki(publicKey)); }
                    finally { CryptographicOperations.ZeroMemory(encodedSeed); inner.Reset(); writer.Reset(); }
                }
                finally { CryptographicOperations.ZeroMemory(seed); }
            default: throw new PasskeyException(PasskeyError.UnsupportedAlgorithm, "No supported algorithm was offered.");
        }

        static byte[] WriterEncode(AsnWriter writer) { writer.PopSequence(); return writer.Encode(); }
    }

    internal static (byte[] Cose, byte[] Spki) ValidateAndEncode(int algorithm, byte[] pkcs8)
    {
        try
        {
            ValidateAlgorithmIdentifier(algorithm, pkcs8);
            switch (algorithm)
            {
                case PasskeyAlgorithms.Es256:
                    using (var key = ECDsa.Create())
                    {
                        key.ImportPkcs8PrivateKey(pkcs8, out var read);
                        if (read != pkcs8.Length || key.ExportParameters(false).Curve.Oid.Value != "1.2.840.10045.3.1.7") throw CredentialProtection.Invalid();
                        var proof = key.SignData(KeyCheck, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
                        if (!key.VerifyData(KeyCheck, proof, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence)) throw CredentialProtection.Invalid();
                        return (AuthenticatorEncoding.EncodePublicKey(key.ExportParameters(false)), key.ExportSubjectPublicKeyInfo());
                    }
                case PasskeyAlgorithms.Rs256:
                    using (var key = RSA.Create())
                    {
                        key.ImportPkcs8PrivateKey(pkcs8, out var read);
                        if (read != pkcs8.Length || key.KeySize is < 2048 or > 4096) throw CredentialProtection.Invalid();
                        var parameters = key.ExportParameters(false);
                        if (!parameters.Exponent!.AsSpan().SequenceEqual(new byte[] { 1, 0, 1 })) throw CredentialProtection.Invalid();
                        var proof = key.SignData(KeyCheck, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
                        if (!key.VerifyData(KeyCheck, proof, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)) throw CredentialProtection.Invalid();
                        return (AuthenticatorEncoding.EncodeRsaPublicKey(parameters), key.ExportSubjectPublicKeyInfo());
                    }
                case PasskeyAlgorithms.Ed25519:
                    var seed = EdSeed(pkcs8);
                    try
                    {
                        var publicKey = new byte[32]; Ed25519.GeneratePublicKey(seed, 0, publicKey, 0);
                        return (AuthenticatorEncoding.EncodeEdPublicKey(publicKey), EdSpki(publicKey));
                    }
                    finally { CryptographicOperations.ZeroMemory(seed); }
                default: throw CredentialProtection.Invalid();
            }
        }
        catch (Exception error) when (error is CryptographicException or AsnContentException or ArgumentException)
        { throw CredentialProtection.Invalid(); }
    }

    private static void ValidateAlgorithmIdentifier(int algorithm, byte[] pkcs8)
    {
        var reader = new AsnReader(pkcs8, AsnEncodingRules.DER);
        var sequence = reader.ReadSequence();
        if (sequence.ReadInteger() != 0) throw CredentialProtection.Invalid();
        var identifier = sequence.ReadSequence();
        var oid = identifier.ReadObjectIdentifier();
        switch (algorithm)
        {
            case PasskeyAlgorithms.Es256:
                if (oid != "1.2.840.10045.2.1" || identifier.ReadObjectIdentifier() != "1.2.840.10045.3.1.7") throw CredentialProtection.Invalid();
                break;
            case PasskeyAlgorithms.Rs256:
                if (oid != "1.2.840.113549.1.1.1") throw CredentialProtection.Invalid();
                if (identifier.HasData) identifier.ReadNull();
                break;
            case PasskeyAlgorithms.Ed25519:
                if (oid != "1.3.101.112") throw CredentialProtection.Invalid();
                break;
            default: throw CredentialProtection.Invalid();
        }
        identifier.ThrowIfNotEmpty();
        var tag = sequence.PeekTag();
        if (tag.TagClass != TagClass.Universal || tag.TagValue != (int)UniversalTagNumber.OctetString || tag.IsConstructed) throw CredentialProtection.Invalid();
        _ = sequence.ReadEncodedValue(); // Inspect structure without making another private-key copy.
        sequence.ThrowIfNotEmpty(); reader.ThrowIfNotEmpty();
    }

    internal static byte[] Sign(int algorithm, byte[] pkcs8, ReadOnlySpan<byte> message)
    {
        switch (algorithm)
        {
            case PasskeyAlgorithms.Es256:
                using (var key = ECDsa.Create())
                {
                    key.ImportPkcs8PrivateKey(pkcs8, out _);
                    return key.SignData(message, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
                }
            case PasskeyAlgorithms.Rs256:
                using (var key = RSA.Create())
                {
                    key.ImportPkcs8PrivateKey(pkcs8, out _);
                    return key.SignData(message, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
                }
            case PasskeyAlgorithms.Ed25519:
                var seed = EdSeed(pkcs8);
                try
                {
                    var signature = new byte[64];
                    Ed25519.Sign(seed.AsSpan(), message, signature.AsSpan());
                    return signature;
                }
                finally { CryptographicOperations.ZeroMemory(seed); }
            default: throw CredentialProtection.Invalid();
        }
    }

    private static byte[] EdSeed(byte[] pkcs8)
    {
        var reader = new AsnReader(pkcs8, AsnEncodingRules.DER);
        var sequence = reader.ReadSequence();
        if (sequence.ReadInteger() != 0) throw CredentialProtection.Invalid();
        var algorithm = sequence.ReadSequence();
        if (algorithm.ReadObjectIdentifier() != "1.3.101.112") throw CredentialProtection.Invalid();
        algorithm.ThrowIfNotEmpty(); // RFC 8410 parameters MUST be absent, not NULL.
        var encoded = sequence.ReadOctetString();
        try
        {
            reader.ThrowIfNotEmpty(); sequence.ThrowIfNotEmpty();
            var inner = new AsnReader(encoded, AsnEncodingRules.DER);
            var seed = inner.ReadOctetString();
            if (inner.HasData || seed.Length != 32) { CryptographicOperations.ZeroMemory(seed); throw CredentialProtection.Invalid(); }
            return seed;
        }
        finally { CryptographicOperations.ZeroMemory(encoded); }
    }
    private static void WriteEdAlgorithm(AsnWriter writer) { writer.PushSequence(); writer.WriteObjectIdentifier("1.3.101.112"); writer.PopSequence(); }
    private static byte[] EdSpki(byte[] publicKey)
    {
        var writer = new AsnWriter(AsnEncodingRules.DER); writer.PushSequence(); WriteEdAlgorithm(writer);
        writer.WriteBitString(publicKey); writer.PopSequence(); return writer.Encode();
    }
}
