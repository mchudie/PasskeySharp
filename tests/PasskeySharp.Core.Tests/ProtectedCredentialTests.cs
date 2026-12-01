using System.Security.Cryptography;

namespace PasskeySharp.Core.Tests;

public sealed class ProtectedCredentialTests
{
    [Fact]
    public void ProtectedRoundTripPreservesIdentityAndSigningKey()
    {
        var key = RandomNumberGenerator.GetBytes(32);
        var context = RandomNumberGenerator.GetBytes(48);
        using var original = CredentialSource.Generate("example.com", new PasskeyUser([1, 2], "one", "One"));
        var protectedValue = original.ProtectForStorage(key, context);
        var metadata = CredentialSource.ReadProtectedMetadata(protectedValue.Metadata, key, context);
        Assert.Equal(original.Info.Id, metadata.Id);
        using var restored = CredentialSource.FromProtectedStorage(protectedValue, key, context);
        Assert.Equal(original.Info.Id, restored.Info.Id);
        Assert.Equal(original.PublicKeySpki, restored.PublicKeySpki);
        using var verifier = ECDsa.Create();
        verifier.ImportSubjectPublicKeyInfo(original.PublicKeySpki, out _);
        Assert.True(verifier.VerifyData(context, restored.Sign(context), HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence));
        CryptographicOperations.ZeroMemory(key);
    }

    [Theory]
    [InlineData("key")]
    [InlineData("context")]
    [InlineData("metadata")]
    [InlineData("secret")]
    public void WrongProtectionInputsNeverRestoreAKey(string field)
    {
        var key = RandomNumberGenerator.GetBytes(32);
        var context = RandomNumberGenerator.GetBytes(48);
        using var source = CredentialSource.Generate("example.com", new PasskeyUser([1], "one", "One"));
        var value = source.ProtectForStorage(key, context);
        var metadata = value.Metadata; var secret = value.Secret;
        if (field == "key") key[0] ^= 1;
        if (field == "context") context[0] ^= 1;
        if (field == "metadata") metadata[^1] ^= 1;
        if (field == "secret") secret[^1] ^= 1;
        var error = Assert.Throws<PasskeyException>(() => CredentialSource.FromProtectedStorage(new ProtectedCredential(metadata, secret), key, context));
        Assert.Equal(PasskeyError.InvalidCredential, error.Error);
        CryptographicOperations.ZeroMemory(key);
    }

    [Fact]
    public void SecretEnvelopeIsBoundToTheExactMetadataCiphertext()
    {
        var key = RandomNumberGenerator.GetBytes(32);
        var context = RandomNumberGenerator.GetBytes(48);
        using var original = CredentialSource.Generate("example.com", new PasskeyUser([1], "one", "One"));
        var first = original.ProtectForStorage(key, context);
        var second = original.ProtectForStorage(key, context);
        Assert.NotEqual(first.Metadata, second.Metadata);
        Assert.NotEqual(first.Secret, second.Secret);
        Assert.Throws<PasskeyException>(() => CredentialSource.FromProtectedStorage(new ProtectedCredential(first.Metadata, second.Secret), key, context));
        CryptographicOperations.ZeroMemory(key);
    }
}
