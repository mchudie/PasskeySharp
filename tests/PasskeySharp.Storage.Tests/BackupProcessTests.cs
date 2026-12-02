using System.Text.Json;
using System.Text.Json.Nodes;
using PasskeySharp.Core;
using PasskeySharp.Storage.Sqlite;
using PasskeySharp.WebAuthn;

namespace PasskeySharp.Storage.Tests;

public sealed class BackupProcessTests
{
    private static CancellationToken Token => TestContext.Current.CancellationToken;
    [Theory]
    [InlineData(-7)]
    [InlineData(-257)]
    [InlineData(-8)]
    public async Task EncryptedBackupRestoresTheOriginalKeyInANewProcessAndDirectory(int algorithm)
    {
        await using var f = await VaultFixture.Create();
        var rp = new RpFixture();
        var node = JsonNode.Parse(rp.Creation().ToJson())!;
        node["pubKeyCredParams"] = new JsonArray(new JsonObject { ["type"] = "public-key", ["alg"] = algorithm });
        var options = JsonSerializer.Deserialize<Fido2NetLib.CredentialCreateOptions>(node.ToJsonString())!;
        var backup = Path.Combine(f.DirectoryPath, "portable.pskb");
        var destination = Path.Combine(f.DirectoryPath, "other-device"); Directory.CreateDirectory(destination);
        var destinationPassword = ("destination-test-" + Guid.NewGuid()).ToCharArray();
        var backupPassword = ("backup-test-" + Guid.NewGuid()).ToCharArray();
        try
        {
            var creation = await Run("backup-register", Path.Combine(f.DirectoryPath, "source.db"), f.Password, options.ToJson());
            var registered = await rp.Register(options, creation.GetProperty("response").GetRawText());
            var request = rp.Request();
            var assertion = await Run("backup-authenticate", Path.Combine(destination, "restored.db"), destinationPassword, request.ToJson());
            await rp.Verify(request, assertion.GetProperty("response").GetRawText(), registered);
            Assert.NotEqual(creation.GetProperty("pid").GetInt32(), assertion.GetProperty("pid").GetInt32());
            Assert.Equal(creation.GetProperty("response").GetProperty("id").GetString(), assertion.GetProperty("response").GetProperty("id").GetString());
            var authData = System.Buffers.Text.Base64Url.DecodeFromChars(assertion.GetProperty("response").GetProperty("response").GetProperty("authenticatorData").GetString()!);
            Assert.Equal(0x18, authData[32] & 0x18);
            await File.WriteAllTextAsync(Path.Combine(f.DirectoryPath, "backup-restart-evidence.json"),
                JsonSerializer.Serialize(new { algorithm, sourcePid = creation.GetProperty("pid").GetInt32(), destinationPid = assertion.GetProperty("pid").GetInt32(), restored = true }), Token);
        }
        finally { Array.Clear(destinationPassword); Array.Clear(backupPassword); }

        async Task<JsonElement> Run(string mode, string path, char[] password, string optionsJson)
        {
            await using var child = new ChildProcess(RpProcess.ProjectAssembly("tests", "PasskeySharp.ProcessHarness"), mode, path, backup);
            await child.Process.StandardInput.WriteLineAsync(password.AsMemory(), Token);
            await child.Process.StandardInput.WriteLineAsync(backupPassword.AsMemory(), Token);
            await child.Process.StandardInput.WriteLineAsync(optionsJson.AsMemory(), Token);
            child.Process.StandardInput.Close();
            return JsonSerializer.Deserialize<JsonElement>(await child.Finish(Token));
        }
    }

    [Fact]
    public async Task PublishedPreview2VaultRequiresExplicitUpgradeAndThenRejectsOldWriters()
    {
        await using var f = await VaultFixture.Create();
        var path = Path.Combine(f.DirectoryPath, "legacy.db");
        var rp = new RpFixture(); var options = rp.Creation();
        string response;
        await using (var child = new ChildProcess(RpProcess.ProjectAssembly("tests", "PasskeySharp.LegacyFixture", "net10.0"), "create", path))
        {
            await child.Process.StandardInput.WriteLineAsync(f.Password.AsMemory(), Token);
            await child.Process.StandardInput.WriteLineAsync(options.ToJson().AsMemory(), Token);
            child.Process.StandardInput.Close(); response = await child.Finish(Token);
        }
        var registered = await rp.Register(options, response);
        await using var vault = await SqliteCredentialStore.OpenAsync(path, cancellationToken: Token);
        await vault.UnlockAsync(f.Password, Token);
        var client = new PasskeyClient(vault, new FixedClientContextProvider("https://login.example.com"),
            new VaultUserInteraction(vault, new TestConsent(), (_, _) => ValueTask.FromResult<char[]?>((char[])f.Password.Clone())));
        var before = rp.Request(registered.Id);
        await rp.Verify(before, (await client.AuthenticateAsync(before.ToJson(), Token)).ToJson(), registered);
        var blocked = await Assert.ThrowsAsync<VaultException>(() => client.RegisterAsync(new RpFixture().Creation().ToJson(), Token));
        Assert.Equal(VaultError.UpgradeRequired, blocked.Error);
        var old = vault.OpenSession();
        vault.WriteObserver = phase => { if (phase == VaultWritePhase.BeforeCommit) throw new IOException("Injected upgrade failure."); };
        await Assert.ThrowsAsync<IOException>(() => vault.UpgradeAsync(f.Password, Token));
        vault.WriteObserver = null;
        Assert.False(old.InvalidationToken.IsCancellationRequested);
        await vault.UpgradeAsync(f.Password, Token);
        Assert.True(old.InvalidationToken.IsCancellationRequested);
        var after = rp.Request(registered.Id);
        await rp.Verify(after, (await client.AuthenticateAsync(after.ToJson(), Token)).ToJson(), registered);
        await using (var child = new ChildProcess(RpProcess.ProjectAssembly("tests", "PasskeySharp.LegacyFixture", "net10.0"), "open", path))
        {
            await child.Process.StandardInput.WriteLineAsync(f.Password.AsMemory(), Token); child.Process.StandardInput.Close();
            Assert.Equal("rejected", (await child.Finish(Token)).Trim());
        }
    }
}
