using System.Formats.Cbor;
using System.Formats.Asn1;
using System.Security.Cryptography;
using PasskeySharp.Core;

namespace PasskeySharp.Core.Tests;

public sealed class AlgorithmSecurityTests
{
    [Fact]
    public void RsaPssRestrictedKeyCannotBeRelabeledAsRs256()
    {
        using var rsa = RSA.Create(2048);
        var original = rsa.ExportPkcs8PrivateKey();
        byte[] changed = [];
        try
        {
            var reader = new AsnReader(original, AsnEncodingRules.DER).ReadSequence();
            _ = reader.ReadInteger(); _ = reader.ReadEncodedValue();
            var writer = new AsnWriter(AsnEncodingRules.DER);
            writer.PushSequence(); writer.WriteInteger(0);
            writer.PushSequence(); writer.WriteObjectIdentifier("1.2.840.113549.1.1.10"); writer.PopSequence();
            writer.WriteEncodedValue(reader.ReadEncodedValue().Span); writer.PopSequence();
            changed = writer.Encode(); writer.Reset();
            Assert.Throws<PasskeyException>(() => CredentialCryptography.ValidateAndEncode(-257, changed));
        }
        finally { CryptographicOperations.ZeroMemory(original); CryptographicOperations.ZeroMemory(changed); }
    }

    [Fact]
    public void Ed25519UsesRfc8032PureMessageVectorAndRfc8410KeyEncoding()
    {
        // Public RFC 8032 section 7.1 TEST 1, never an application credential.
        var seed = Convert.FromHexString("9D61B19DEFFD5A60BA844AF492EC2CC44449C5697B326919703BAC031CAE7F60");
        byte[] pkcs8 = [.. Convert.FromHexString("302E020100300506032B657004220420"), .. seed];
        var material = CredentialCryptography.ValidateAndEncode(-8, pkcs8);
        Assert.Equal("D75A980182B10AB7D54BFED3C964073A0EE172F3DAA62325AF021A68F707511A", Convert.ToHexString(material.Spki.AsSpan(material.Spki.Length - 32)));
        Assert.Equal("E5564300C360AC729086E2CC806E828A84877F1EB8E5D974D873E065224901555FB8821590A33BACC61E39701CF9B46BD25BF5F0595BBE24655141438E7A100B",
            Convert.ToHexString(CredentialCryptography.Sign(-8, pkcs8, [])));
        CryptographicOperations.ZeroMemory(seed); CryptographicOperations.ZeroMemory(pkcs8);
    }

    [Theory]
    [InlineData(-7, -257)]
    [InlineData(-7, -8)]
    [InlineData(-257, -7)]
    [InlineData(-8, -257)]
    public void AuthenticatedEnvelopeCannotRelabelTheKeyType(int originalAlgorithm, int claimedAlgorithm)
    {
        using var source = CredentialSource.Generate("example.com", new([1], "one", "One"), algorithm: originalAlgorithm);
        var key = RandomNumberGenerator.GetBytes(32); byte[] context = [1, 2, 3];
        var encrypted = source.ProtectForStorage(key, context);
        var privateKey = CredentialProtection.Decrypt(encrypted.Secret, key, context, "private-key", 4096, SHA256.HashData(encrypted.Metadata));
        var metadata = CredentialProtection.EncodeMetadata(new(source.Info.Id, "example.com", source.Info.User, true, claimedAlgorithm, false));
        try
        {
            var wrappedMetadata = CredentialProtection.Encrypt(metadata, key, context, "metadata");
            var wrappedKey = CredentialProtection.Encrypt(privateKey, key, context, "private-key", SHA256.HashData(wrappedMetadata));
            Assert.Throws<PasskeyException>(() => CredentialSource.FromProtectedStorage(new(wrappedMetadata, wrappedKey), key, context));
        }
        finally { CryptographicOperations.ZeroMemory(privateKey); CryptographicOperations.ZeroMemory(metadata); CryptographicOperations.ZeroMemory(key); }
    }

    [Fact]
    public void UnsupportedCurvesWeakRsaAndEd25519NullParametersAreRejected()
    {
        using var curve = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        using var weakRsa = RSA.Create(1024); // Deliberately unacceptable test key.
        var ec = curve.ExportPkcs8PrivateKey(); var rsa = weakRsa.ExportPkcs8PrivateKey();
        byte[] ed = [.. Convert.FromHexString("3030020100300706032B6570050004220420"), .. new byte[32]];
        try
        {
            Assert.Throws<PasskeyException>(() => CredentialCryptography.ValidateAndEncode(-7, ec));
            Assert.Throws<PasskeyException>(() => CredentialCryptography.ValidateAndEncode(-257, rsa));
            Assert.Throws<PasskeyException>(() => CredentialCryptography.ValidateAndEncode(-8, ed));
        }
        finally { CryptographicOperations.ZeroMemory(ec); CryptographicOperations.ZeroMemory(rsa); CryptographicOperations.ZeroMemory(ed); }
    }

    [Fact]
    public async Task NegotiationPreservesOfferedOrderAndDoesNotAliasNewIdentifiers()
    {
        using var store = new InMemoryCredentialStore();
        var authenticator = new SoftwareAuthenticator(store, new TestInteraction());
        var result = await authenticator.MakeCredentialAsync(Requests.Create(algorithms: [-9, -19, -257, -7]), TestContext.Current.CancellationToken);
        Assert.Equal(-257, result.PublicKeyAlgorithm);
        using var source = await store.ReadAsync("example.com", result.CredentialId, TestContext.Current.CancellationToken);
        Assert.Equal(-257, source!.Info.Algorithm);
        var reader = new CborReader(source.CosePublicKey);
        Assert.Equal(4, reader.ReadStartMap());
        Assert.Equal(1, reader.ReadInt32()); Assert.Equal(3, reader.ReadInt32());
        Assert.Equal(3, reader.ReadInt32()); Assert.Equal(-257, reader.ReadInt32());
        Assert.False(PasskeyAlgorithms.IsSupported(-9)); Assert.False(PasskeyAlgorithms.IsSupported(-19));
    }

    [Theory]
    [InlineData(-7)]
    [InlineData(-257)]
    [InlineData(-8)]
    public void PrivateKeyImportRejectsTrailingAsn1Data(int algorithm)
    {
        var key = CredentialCryptography.Generate(algorithm);
        byte[] invalid = [.. key.PrivateKey, 0];
        try { Assert.Throws<PasskeyException>(() => CredentialCryptography.ValidateAndEncode(algorithm, invalid)); }
        finally { CryptographicOperations.ZeroMemory(key.PrivateKey); CryptographicOperations.ZeroMemory(invalid); }
    }

    [Fact]
    public void SingleDeviceBackupFlagsCannotEnterThisMultiDeviceProfile()
    {
        using var source = CredentialSource.Generate("example.com", new([1], "one", "One"));
        var writer = new CborWriter(CborConformanceMode.Ctap2Canonical);
        writer.WriteStartArray(11); writer.WriteInt32(2);
        writer.WriteByteString(System.Buffers.Text.Base64Url.DecodeFromChars(source.Info.Id)); writer.WriteTextString("example.com");
        writer.WriteByteString([1]); writer.WriteTextString("one"); writer.WriteTextString("One"); writer.WriteBoolean(true); writer.WriteInt32(-7);
        writer.WriteBoolean(false); writer.WriteBoolean(true); writer.WriteUInt32(0); writer.WriteEndArray();
        var key = RandomNumberGenerator.GetBytes(32);
        try
        {
            var encrypted = CredentialProtection.Encrypt(writer.Encode(), key, "flags-test"u8, "metadata");
            Assert.Throws<PasskeyException>(() => CredentialSource.ReadProtectedMetadata(encrypted, key, "flags-test"u8));
        }
        finally { CryptographicOperations.ZeroMemory(key); }
    }

    [Fact]
    public void DeterministicProtectedRecordMutationCorpusAlwaysFailsAuthentication()
    {
        using var source = CredentialSource.Generate("example.com", new([1], "one", "One"));
        var key = RandomNumberGenerator.GetBytes(32);
        var encrypted = source.ProtectForStorage(key, "mutation-test"u8);
        var random = new Random(417);
        try
        {
            for (var i = 0; i < 128; i++)
            {
                var metadata = encrypted.Metadata; var secret = encrypted.Secret;
                var selected = i % 2 == 0 ? metadata : secret;
                selected[random.Next(selected.Length)] ^= (byte)(1 << random.Next(8));
                Assert.Throws<PasskeyException>(() => CredentialSource.FromProtectedStorage(new(metadata, secret), key, "mutation-test"u8));
            }
        }
        finally { CryptographicOperations.ZeroMemory(key); }
    }
}
