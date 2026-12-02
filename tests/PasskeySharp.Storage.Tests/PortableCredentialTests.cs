using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using Fido2NetLib;
using PasskeySharp.Core;
using PasskeySharp.PortabilityExample;
using PasskeySharp.Storage.Sqlite;

namespace PasskeySharp.Storage.Tests;

public sealed class PortableCredentialTests
{
    private static CancellationToken Token => TestContext.Current.CancellationToken;

    [Fact]
    public async Task RepeatingBackupStateIsANoOpAfterFreshAuthentication()
    {
        await using var f = await VaultFixture.Create();
        var created = await f.Client().RegisterAsync(new RpFixture().Creation().ToJson(), Token);
        var session = f.Vault.OpenSession();
        await f.Vault.SetCredentialBackupStateAsync("example.com", created.Id, false, f.Password, Token);
        Assert.False(session.InvalidationToken.IsCancellationRequested);
        await f.Vault.SetCredentialBackupStateAsync("example.com", created.Id, true, f.Password, Token);
        Assert.True(session.InvalidationToken.IsCancellationRequested);
    }

    [Fact]
    public void VaultKdfAndEmptyBackupPropagateCancellation()
    {
        using var cancellation = new CancellationTokenSource(); cancellation.Cancel();
        var password = "Synthetic-cancelled-password!".ToCharArray(); var key = new byte[32];
        Assert.Throws<OperationCanceledException>(() => VaultHeader.Wrap(key, password, new(), cancellationToken: cancellation.Token));
        Assert.Throws<OperationCanceledException>(() => VaultHeader.Derive(password, new byte[16], new(), cancellation.Token));
        Assert.Throws<OperationCanceledException>(() => VaultBackupFormat.Encode([], password, new(), cancellation.Token));
        Array.Clear(password);
    }
    public static IEnumerable<object[]> Modes => from algorithm in new[] { -7, -257, -8 }
        from mode in Enum.GetValues<PasskeyDataProtection>() select new object[] { algorithm, mode };

    [Theory, MemberData(nameof(Modes))]
    public async Task IndependentRpAcceptsANewChallengeAfterExportXlsxAndNewProcessRestore(int algorithm, PasskeyDataProtection mode)
    {
        await using var f = await VaultFixture.Create(); // Provides an isolated test directory, not the credential store.
        var rp = new RpFixture(); var node = JsonNode.Parse(rp.Creation().ToJson())!;
        node["pubKeyCredParams"] = new JsonArray(new JsonObject { ["type"] = "public-key", ["alg"] = algorithm });
        var creation = JsonSerializer.Deserialize<CredentialCreateOptions>(node.ToJsonString())!;
        var key = RandomNumberGenerator.GetBytes(32);
        var originalDb = Path.Combine(f.DirectoryPath, "business.db"); var exported = Path.Combine(f.DirectoryPath, "exported.txt");
        var restoredDir = Directory.CreateDirectory(Path.Combine(f.DirectoryPath, "new-process")).FullName;
        using var first = await RunChild("portable-register", originalDb, mode, creation.ToJson(), key, exported);
        var firstResponse = first.RootElement.GetProperty("response").GetRawText();
        var registered = await rp.Register(creation, firstResponse);
        var package = await File.ReadAllTextAsync(exported, Token);
        var xlsx = Path.Combine(f.DirectoryPath, "transfer.xlsx"); CredentialTables.WriteXlsx(xlsx, [package]);
        var fromTable = Assert.Single(CredentialTables.ReadXlsx(xlsx)); Assert.Equal(package, fromTable);
        var restoredFile = Path.Combine(restoredDir, "PasskeyData.txt"); await File.WriteAllTextAsync(restoredFile, fromTable, Token);
        File.Delete(originalDb); File.Delete(exported); // The authentication process has neither the original store nor its file path.
        var request = rp.Request(registered.Id); Assert.NotEqual(creation.Challenge, request.Challenge);
        using var second = await RunChild("portable-authenticate", restoredFile, mode, request.ToJson(), key);
        var secondResponse = second.RootElement.GetProperty("response").GetRawText();
        await rp.Verify(request, secondResponse, registered);
        Assert.NotEqual(first.RootElement.GetProperty("pid").GetInt32(), second.RootElement.GetProperty("pid").GetInt32());
        Assert.Equal(first.RootElement.GetProperty("response").GetProperty("id").GetString(), second.RootElement.GetProperty("response").GetProperty("id").GetString());
        Assert.Equal(package, await File.ReadAllTextAsync(restoredFile, Token));
        var authData = Base64Url.DecodeFromChars(second.RootElement.GetProperty("response").GetProperty("response").GetProperty("authenticatorData").GetString()!);
        Assert.Equal(0u, System.Buffers.Binary.BinaryPrimitives.ReadUInt32BigEndian(authData.AsSpan(33, 4)));
        await File.WriteAllTextAsync(Path.Combine(f.DirectoryPath, "portable-evidence.json"), JsonSerializer.Serialize(new
        {
            algorithm, mode = mode.ToString(), registrationPid = first.RootElement.GetProperty("pid").GetInt32(),
            authenticationPid = second.RootElement.GetProperty("pid").GetInt32(), originalDatabaseDeleted = true,
            newChallenge = true, sameCredential = true, independentFido2Accepted = true, xlsxLibraryRoundtrip = true, excelApplicationUsed = false
        }), Token);
        CryptographicOperations.ZeroMemory(key);
    }

    private static async Task<JsonDocument> RunChild(string command, string path, PasskeyDataProtection mode, string options, byte[] key, string extra = "")
    {
        await using var child = new ChildProcess(RpProcess.ProjectAssembly("tests", "PasskeySharp.ProcessHarness"), command, path, mode.ToString(), extra);
        // Plaintext restoration receives no password or external key. Public RP options are not unlock material.
        await child.Process.StandardInput.WriteLineAsync((mode == PasskeyDataProtection.Password ? "Synthetic-process-password!" : "").AsMemory(), Token);
        await child.Process.StandardInput.WriteLineAsync((mode == PasskeyDataProtection.ExternalKey ? Base64Url.EncodeToString(key) : "").AsMemory(), Token);
        await child.Process.StandardInput.WriteLineAsync(options.AsMemory(), Token); child.Process.StandardInput.Close();
        return JsonDocument.Parse(await child.Finish(Token));
    }

    [Fact]
    public async Task VaultSingleExportImportAndBackupStateAreIndependent()
    {
        await using var source = await VaultFixture.Create(); await using var target = await VaultFixture.Create();
        var rp = new RpFixture(); var creation = rp.Creation(); var created = await source.Client().RegisterAsync(creation.ToJson(), Token);
        var registered = await rp.Register(creation, created.ToJson());
        var text = await source.Vault.ExportCredentialUnencryptedAsync("example.com", created.Id, source.Password, Token);
        using var decoded = PasskeyData.DeserializeUnencrypted(text); Assert.False(decoded.Info.BackupState);
        Assert.False(Assert.Single(await source.Vault.FindAsync("example.com", Token)).BackupState);
        Assert.True(await target.Vault.ImportCredentialAsync(decoded, target.Password, Token));
        Assert.False(await target.Vault.ImportCredentialAsync(decoded, target.Password, Token));
        var request = rp.Request(registered.Id); await rp.Verify(request, (await target.Client().AuthenticateAsync(request.ToJson(), Token)).ToJson(), registered);
        await target.Vault.SetCredentialBackupStateAsync("example.com", created.Id, true, target.Password, Token);
        Assert.False(await target.Vault.ImportCredentialAsync(decoded, target.Password, Token));
        Assert.True(Assert.Single(await target.Vault.FindAsync("example.com", Token)).BackupState); // Old exports cannot roll back local BS.
        var key = RandomNumberGenerator.GetBytes(32);
        var withKey = await source.Vault.ExportCredentialWithKeyAsync("example.com", created.Id, source.Password, key, Token);
        using var keyCopy = PasskeyData.DeserializeWithKey(withKey, key); Assert.Equal(decoded.Info.Id, keyCopy.Info.Id);
        var withPassword = await source.Vault.ExportCredentialWithPasswordAsync("example.com", created.Id, source.Password, "Separate-export-password!".AsMemory(), cancellationToken: Token);
        using var passwordCopy = PasskeyData.DeserializeWithPassword(withPassword, "Separate-export-password!", Token); Assert.Equal(decoded.Info.Id, passwordCopy.Info.Id);
        await Assert.ThrowsAsync<VaultException>(() => source.Vault.ExportCredentialUnencryptedAsync("example.com", created.Id, "wrong".AsMemory(), Token));
        CryptographicOperations.ZeroMemory(key);
    }

    [Fact]
    public async Task VaultImportRejectsConflictsAndRollsBackFailedCommit()
    {
        await using var f = await VaultFixture.Create();
        using var first = await SyntheticCredentials.CreateAsync(-7, token: Token);
        f.Vault.WriteObserver = phase => { if (phase == VaultWritePhase.BeforeCommit) throw new IOException("Synthetic commit failure."); };
        await Assert.ThrowsAsync<IOException>(() => f.Vault.ImportCredentialAsync(first, f.Password, Token));
        f.Vault.WriteObserver = null; Assert.Empty(await f.Vault.FindAsync("example.com", Token));
        Assert.True(await f.Vault.ImportCredentialAsync(first, f.Password, Token));
        // Same ID with a different valid key, using a second synthetic registration payload and preserving its key field.
        using var second = await SyntheticCredentials.CreateAsync(-7, token: Token);
        var donor = PasskeyData.SerializeUnencryptedBytes(second);
        var reader = new System.Formats.Cbor.CborReader(donor); reader.ReadStartArray(); reader.ReadInt32();
        var donorId = reader.ReadByteString();
        var targetId = Base64Url.DecodeFromChars(first.Info.Id);
        var offset = donor.AsSpan().IndexOf(donorId); targetId.CopyTo(donor, offset);
        using var conflicting = PasskeyData.DeserializeUnencryptedBytes(donor);
        Assert.Equal(VaultError.BackupConflict, (await Assert.ThrowsAsync<VaultException>(() => f.Vault.ImportCredentialAsync(conflicting, f.Password, Token))).Error);
        Assert.Single(await f.Vault.FindAsync("example.com", Token));
        CryptographicOperations.ZeroMemory(donor);
    }

    [Theory]
    [InlineData("lock")]
    [InlineData("delete")]
    [InlineData("password")]
    public async Task PreviouslyReadSourcesCannotExportAfterRevocation(string change)
    {
        await using var f = await VaultFixture.Create();
        var created = await f.Client().RegisterAsync(new RpFixture().Creation().ToJson(), Token);
        using var read = (await f.Vault.ReadAsync("example.com", created.Id, Token))!;
        using var copy = read.Copy();
        if (change == "lock") await f.Vault.LockAsync(Token);
        else if (change == "delete") await f.Vault.DeleteAsync("example.com", created.Id, Token);
        else await f.Vault.ChangePasswordAsync(f.Password, "changed-synthetic-password!".AsMemory(), Token);
        var error = Record.Exception(() => PasskeyData.SerializeUnencrypted(copy));
        Assert.True(error is OperationCanceledException or VaultException or PasskeyException { Error: PasskeyError.CredentialChanged });
    }

    [Fact]
    public async Task ReadOnlyVaultCanExportWithoutChangingState()
    {
        await using var f = await VaultFixture.Create();
        var created = await f.Client().RegisterAsync(new RpFixture().Creation().ToJson(), Token);
        await using var readOnly = await SqliteCredentialStore.OpenAsync(f.Path, new SqliteVaultOptions { ReadOnly = true }, Token);
        await readOnly.UnlockAsync(f.Password, Token);
        var data = await readOnly.ExportCredentialUnencryptedAsync("example.com", created.Id, f.Password, Token);
        using var restored = PasskeyData.DeserializeUnencrypted(data);
        Assert.Equal(created.Id, restored.Info.Id); Assert.False(restored.Info.BackupState);
    }

    [Fact]
    public async Task ImportedRsa4096AuthenticatesAgainstAnIndependentRp()
    {
        // Independent synthetic registration encoder: the SDK intentionally still generates RSA-2048.
        using var source = await SyntheticCredentials.CreateAsync(-257, rsa4096: true, token: Token);
        var rp = new RpFixture(); rp.User.Id = source.Info.User.UserHandle;
        var creation = rp.Creation();
        using var rsa = RSA.Create(); rsa.ImportSubjectPublicKeyInfo(source.ExportSubjectPublicKeyInfo(), out _);
        var pub = rsa.ExportParameters(false);
        var cose = new System.Formats.Cbor.CborWriter(System.Formats.Cbor.CborConformanceMode.Ctap2Canonical);
        cose.WriteStartMap(4); cose.WriteInt32(1); cose.WriteInt32(3); cose.WriteInt32(3); cose.WriteInt32(-257);
        cose.WriteInt32(-1); cose.WriteByteString(pub.Modulus!); cose.WriteInt32(-2); cose.WriteByteString(pub.Exponent!); cose.WriteEndMap();
        var id = Base64Url.DecodeFromChars(source.Info.Id); var publicCose = cose.Encode(); var auth = new byte[55 + id.Length + publicCose.Length];
        SHA256.HashData("example.com"u8).CopyTo(auth, 0); auth[32] = 0x4d;
        System.Buffers.Binary.BinaryPrimitives.WriteUInt16BigEndian(auth.AsSpan(53, 2), (ushort)id.Length);
        id.CopyTo(auth, 55); publicCose.CopyTo(auth, 55 + id.Length);
        var attestation = new System.Formats.Cbor.CborWriter(System.Formats.Cbor.CborConformanceMode.Ctap2Canonical);
        attestation.WriteStartMap(3); attestation.WriteTextString("fmt"); attestation.WriteTextString("none");
        attestation.WriteTextString("attStmt"); attestation.WriteStartMap(0); attestation.WriteEndMap();
        attestation.WriteTextString("authData"); attestation.WriteByteString(auth); attestation.WriteEndMap();
        var clientData = JsonSerializer.SerializeToUtf8Bytes(new { type = "webauthn.create", challenge = Base64Url.EncodeToString(creation.Challenge),
            origin = "https://login.example.com", crossOrigin = false });
        var response = JsonSerializer.Serialize(new { id = source.Info.Id, rawId = source.Info.Id, type = "public-key",
            response = new { clientDataJSON = Base64Url.EncodeToString(clientData), attestationObject = Base64Url.EncodeToString(attestation.Encode()), transports = new[] { "internal" } },
            clientExtensionResults = new { }, authenticatorAttachment = "platform" });
        var registered = await rp.Register(creation, response);
        using var restored = PasskeyData.DeserializeUnencrypted(PasskeyData.SerializeUnencrypted(source));
        using var store = new InMemoryCredentialStore(); await store.SaveAsync(restored, [], Token);
        var client = new PasskeySharp.WebAuthn.PasskeyClient(store, new PasskeySharp.WebAuthn.FixedClientContextProvider("https://login.example.com"), SyntheticCredentials.Interaction);
        var request = rp.Request(registered.Id); await rp.Verify(request, (await client.AuthenticateAsync(request.ToJson(), Token)).ToJson(), registered);
    }
}
