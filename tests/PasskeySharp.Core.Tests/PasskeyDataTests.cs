using System.Buffers.Text;
using System.Formats.Cbor;
using System.Security.Cryptography;
using System.Text;

namespace PasskeySharp.Core.Tests;

public sealed class PasskeyDataTests
{
    private static CancellationToken Token => TestContext.Current.CancellationToken;
    private const string Password = "Synthetic-export-password!";

    [Fact]
    public void FrozenVersionOneVectorsRemainReadableAndByteStable()
    {
        using var json = System.Text.Json.JsonDocument.Parse(File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "TestData", "passkey-data-v1.json")));
        var root = json.RootElement; var key = Base64Url.DecodeFromChars(root.GetProperty("key").GetString()!);
        var password = root.GetProperty("password").GetString()!;
        foreach (var vector in root.GetProperty("vectors").EnumerateArray())
        {
            var plain = vector.GetProperty("plain").GetString()!;
            using var u = PasskeyData.DeserializeUnencrypted(plain);
            using var p = PasskeyData.DeserializeWithPassword(vector.GetProperty("password").GetString()!, password, Token);
            using var k = PasskeyData.DeserializeWithKey(vector.GetProperty("externalKey").GetString()!, key);
            foreach (var source in new[] { u, p, k })
            {
                Assert.Equal(plain, PasskeyData.SerializeUnencrypted(source));
                Assert.Equal(vector.GetProperty("credentialId").GetString(), source.Info.Id);
                Assert.Equal(vector.GetProperty("spki").GetString(), Base64Url.EncodeToString(source.ExportSubjectPublicKeyInfo()));
            }
        }
        CryptographicOperations.ZeroMemory(key);
    }
    public static IEnumerable<object[]> Modes => from algorithm in new[] { -7, -257, -8 }
        from mode in Enum.GetValues<PasskeyDataProtection>() select new object[] { algorithm, mode };

    [Theory, MemberData(nameof(Modes))]
    public void AllFormsRestoreTheSameCredentialAndPreserveBackupState(int algorithm, PasskeyDataProtection mode)
    {
        using var original = CredentialSource.Generate("example.com", new PasskeyUser([0, 255, 3], "名字", "Display 😀"), algorithm: algorithm);
        using var backedUp = original.WithBackupState(true);
        var key = RandomNumberGenerator.GetBytes(32);
        var text = Encode(backedUp, mode, key);
        Assert.Equal(mode, PasskeyData.GetProtection(text));
        Assert.DoesNotContain('\n', text); Assert.DoesNotContain('=', text);
        using var restored = Decode(text, mode, key);
        Assert.Equal(PasskeyData.SerializeUnencrypted(backedUp), PasskeyData.SerializeUnencrypted(restored));
        Assert.Equal(original.PublicKeySpki, restored.PublicKeySpki);
        Assert.True(restored.Info.BackupState);
        var core = PasskeyData.SerializeUnencryptedBytes(restored);
        using var fromBytes = PasskeyData.DeserializeUnencryptedBytes(core);
        Assert.Equal(original.Info.Id, fromBytes.Info.Id);
        CryptographicOperations.ZeroMemory(core); CryptographicOperations.ZeroMemory(key);
    }

    [Fact]
    public void Rsa4096AndMaximumMetadataSurviveAllForms()
    {
        using var rsa = RSA.Create(4096);
        var id = Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(1023));
        var rp = string.Join('.', new string('a', 63), new string('b', 63), new string('c', 63), new string('d', 61));
        var info = new CredentialInfo(id, rp, new PasskeyUser(new byte[64], new string('界', 341), string.Concat(Enumerable.Repeat("😀", 256))), true, -257, false);
        var raw = rsa.ExportPkcs8PrivateKey(); var core = PasskeyData.EncodeCore(info, raw);
        using var source = PasskeyData.DeserializeUnencryptedBytes(core);
        var key = RandomNumberGenerator.GetBytes(32);
        foreach (var mode in Enum.GetValues<PasskeyDataProtection>())
        {
            var text = Encode(source, mode, key);
            Assert.True(text.Length < PasskeyData.MaximumTextLength);
            using var restored = Decode(text, mode, key);
            Assert.Equal(info.Id, restored.Info.Id); Assert.Equal(info.User.DisplayName, restored.Info.User.DisplayName);
            var data = RandomNumberGenerator.GetBytes(73);
            Assert.True(rsa.VerifyData(data, restored.Sign(data), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
        }
        CryptographicOperations.ZeroMemory(raw); CryptographicOperations.ZeroMemory(core); CryptographicOperations.ZeroMemory(key);
    }

    [Theory]
    [InlineData(-7, -257)]
    [InlineData(-257, -8)]
    [InlineData(-8, -7)]
    public void AlgorithmRelabelingIsRejected(int generated, int declared)
    {
        var material = CredentialCryptography.Generate(generated);
        var info = new CredentialInfo(Base64Url.EncodeToString(new byte[32]), "example.com", new PasskeyUser([1], "n", "d"), true, declared, false);
        var bytes = PasskeyData.EncodeCore(info, material.PrivateKey);
        Assert.Equal(PasskeyDataError.InvalidData, Assert.Throws<PasskeyDataException>(() => PasskeyData.DeserializeUnencryptedBytes(bytes)).Error);
        CryptographicOperations.ZeroMemory(bytes); CryptographicOperations.ZeroMemory(material.PrivateKey);
    }

    [Fact]
    public void PlaintextHasNoMetadataAuthenticationButStrictStructureAndVersion()
    {
        using var source = CredentialSource.Generate("example.com", new PasskeyUser([1], "n", "d"));
        var bytes = PasskeyData.SerializeUnencryptedBytes(source);
        Assert.Equal(0x89, bytes[0]); Assert.Equal(1, bytes[1]);
        var future = (byte[])bytes.Clone(); future[1] = 2;
        Assert.Equal(PasskeyDataError.UnsupportedVersion, Assert.Throws<PasskeyDataException>(() => PasskeyData.DeserializeUnencryptedBytes(future)).Error);
        Assert.Throws<PasskeyDataException>(() => PasskeyData.DeserializeUnencryptedBytes(bytes[..^1]));
        Assert.Throws<PasskeyDataException>(() => PasskeyData.DeserializeUnencryptedBytes((byte[])[.. bytes, 0]));
        Assert.Throws<PasskeyDataException>(() => PasskeyData.DeserializeUnencryptedBytes((byte[])[0x89, 0x18, 1, .. bytes[2..]]));
        var text = PasskeyData.SerializeUnencrypted(source);
        foreach (var bad in new[] { text + "=", " " + text, text + "\n", "PSKU:" + text[5..] })
            Assert.Throws<PasskeyDataException>(() => PasskeyData.DeserializeUnencrypted(bad));
        // A valid plaintext edit remains valid: structural/key checks are not proof of provenance.
        var material = CredentialCryptography.Generate(-7);
        var edited = new CredentialInfo(source.Info.Id, source.Info.RpId, new PasskeyUser([1], "edited", "edited"));
        var editedBytes = PasskeyData.EncodeCore(edited, material.PrivateKey);
        using var accepted = PasskeyData.DeserializeUnencryptedBytes(editedBytes);
        Assert.Equal("edited", accepted.Info.User.Name);
        foreach (var b in new[] { bytes, future, editedBytes, material.PrivateKey }) CryptographicOperations.ZeroMemory(b);
    }

    [Fact]
    public void EncryptionRejectsWrongUnlockTamperingAndModeDowngrades()
    {
        using var source = CredentialSource.Generate("example.com", new PasskeyUser([1], "n", "d"));
        var key = RandomNumberGenerator.GetBytes(32);
        var external = PasskeyData.SerializeWithKey(source, key);
        Assert.NotEqual(external, PasskeyData.SerializeWithKey(source, key));
        Assert.Equal(PasskeyDataError.AuthenticationFailed, Assert.Throws<PasskeyDataException>(() => PasskeyData.DeserializeWithKey(external, new byte[32])).Error);
        Assert.Throws<PasskeyDataException>(() => PasskeyData.DeserializeUnencrypted(external));
        Assert.Throws<PasskeyDataException>(() => PasskeyData.DeserializeUnencrypted("psku:" + external[5..]));
        var package = Base64Url.DecodeFromChars(external.AsSpan(5));
        // Longer encodings of an otherwise identical outer byte-string length must not create aliases.
        Assert.Equal(0x54, package[1]); // v1 external-key header is a 20-byte bstr.
        var nonCanonical = (byte[])[0x82, 0x58, 0x14, .. package[2..]];
        Assert.Equal(PasskeyDataError.InvalidData, Assert.Throws<PasskeyDataException>(() =>
            PasskeyData.DeserializeWithKey("pskk:" + Base64Url.EncodeToString(nonCanonical), key)).Error);
        for (var i = 0; i < package.Length; i++)
        {
            var changed = (byte[])package.Clone(); changed[i] ^= 0x80;
            Assert.Throws<PasskeyDataException>(() => PasskeyData.DeserializeWithKey("pskk:" + Base64Url.EncodeToString(changed), key));
        }
        var password = PasskeyData.SerializeWithPassword(source, Password, cancellationToken: Token);
        Assert.Equal(PasskeyDataError.AuthenticationFailed, Assert.Throws<PasskeyDataException>(() => PasskeyData.DeserializeWithPassword(password, "wrong", Token)).Error);
        var (header, sealedBytes) = Unpack(password);
        header[^1] ^= 1;
        Assert.Equal(PasskeyDataError.AuthenticationFailed, Assert.Throws<PasskeyDataException>(() => PasskeyData.DeserializeWithPassword(Pack(header, sealedBytes), Password, Token)).Error);
        header[1] = 2;
        Assert.Equal(PasskeyDataError.UnsupportedVersion, Assert.Throws<PasskeyDataException>(() => PasskeyData.DeserializeWithPassword(Pack(header, sealedBytes), Password, Token)).Error);
        CryptographicOperations.ZeroMemory(key);
    }

    [Theory]
    [InlineData(65535, 3, 4)]
    [InlineData(262145, 3, 4)]
    [InlineData(65536, 2, 4)]
    [InlineData(65536, 11, 4)]
    [InlineData(65536, 3, 0)]
    [InlineData(65536, 3, 5)]
    public void UnauthenticatedKdfCostsAreBoundedBeforeDerivation(int memory, int iterations, int lanes)
    {
        var w = new CborWriter(CborConformanceMode.Ctap2Canonical); w.WriteStartArray(6);
        w.WriteInt32(1); w.WriteInt32(1); w.WriteInt32(memory); w.WriteInt32(iterations); w.WriteInt32(lanes);
        w.WriteByteString(new byte[16]); w.WriteEndArray();
        Assert.Equal(PasskeyDataError.ResourceLimitExceeded,
            Assert.Throws<PasskeyDataException>(() => PasskeyData.DeserializeWithPassword(Pack(w.Encode(), new byte[64]), Password, Token)).Error);
    }

    [Fact]
    public void SizeAndCancellationLimitsDoNotProduceCredentials()
    {
        Assert.Equal(PasskeyDataError.ResourceLimitExceeded, Assert.Throws<PasskeyDataException>(() => PasskeyData.DeserializeUnencrypted("psku:" + new string('A', PasskeyData.MaximumTextLength))).Error);
        Assert.Throws<PasskeyDataException>(() => PasskeyData.DeserializeUnencryptedBytes(new byte[PasskeyData.MaximumPayloadBytes + 1]));
        using var source = CredentialSource.Generate("example.com", new PasskeyUser([1], "n", "d"));
        using var cancelled = new CancellationTokenSource(); cancelled.Cancel();
        Assert.Throws<OperationCanceledException>(() => PasskeyData.SerializeWithPassword(source, Password, cancellationToken: cancelled.Token));
        Assert.Throws<ArgumentException>(() => PasskeyData.SerializeWithPassword(source, "short", cancellationToken: Token));
        Assert.Throws<ArgumentException>(() => PasskeyData.SerializeWithPassword(source, "invalid-surrogate-\ud800", cancellationToken: Token));
        Assert.Throws<ArgumentException>(() => PasskeyData.SerializeWithKey(source, new byte[31]));
    }

    [Fact]
    public void PortableExportChecksAndReleasesStoreLeaseIncludingCopies()
    {
        using var original = CredentialSource.Generate("example.com", new PasskeyUser([1], "n", "d"));
        var key = RandomNumberGenerator.GetBytes(32); var encrypted = original.ProtectForStorage(key, "guard"u8);
        var revoked = false; var acquired = 0; var released = 0;
        using var guarded = CredentialSource.FromProtectedStorage(encrypted, key, "guard"u8, () =>
        {
            if (revoked) throw new OperationCanceledException();
            acquired++; return new Lease(() => released++);
        });
        using var copy = guarded.Copy();
        Assert.NotEmpty(PasskeyData.SerializeUnencrypted(copy)); Assert.Equal(1, acquired); Assert.Equal(1, released);
        revoked = true;
        Assert.Throws<OperationCanceledException>(() => PasskeyData.SerializeUnencryptedBytes(copy));
        Assert.Throws<OperationCanceledException>(() => PasskeyData.SerializeWithKey(copy, key));
        Assert.Throws<OperationCanceledException>(() => PasskeyData.SerializeWithPassword(copy, Password, cancellationToken: Token));
        CryptographicOperations.ZeroMemory(key);
    }

    private sealed class Lease(Action release) : IDisposable { public void Dispose() => release(); }
    private static string Encode(CredentialSource source, PasskeyDataProtection mode, byte[] key) => mode switch
    {
        PasskeyDataProtection.Unencrypted => PasskeyData.SerializeUnencrypted(source),
        PasskeyDataProtection.Password => PasskeyData.SerializeWithPassword(source, Password, cancellationToken: Token),
        _ => PasskeyData.SerializeWithKey(source, key)
    };
    private static CredentialSource Decode(string text, PasskeyDataProtection mode, byte[] key) => mode switch
    {
        PasskeyDataProtection.Unencrypted => PasskeyData.DeserializeUnencrypted(text),
        PasskeyDataProtection.Password => PasskeyData.DeserializeWithPassword(text, Password, Token),
        _ => PasskeyData.DeserializeWithKey(text, key)
    };
    private static (byte[], byte[]) Unpack(string text)
    {
        var r = new CborReader(Base64Url.DecodeFromChars(text.AsSpan(5)), CborConformanceMode.Ctap2Canonical);
        r.ReadStartArray(); return (r.ReadByteString(), r.ReadByteString());
    }
    private static string Pack(byte[] header, byte[] sealedBytes)
    {
        var w = new CborWriter(CborConformanceMode.Ctap2Canonical); w.WriteStartArray(2);
        w.WriteByteString(header); w.WriteByteString(sealedBytes); w.WriteEndArray();
        return "pskp:" + Base64Url.EncodeToString(w.Encode());
    }
}
