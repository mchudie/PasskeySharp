using System.Text.Json.Nodes;
using PasskeySharp.Core;
using PasskeySharp.Storage.Sqlite;

namespace PasskeySharp.Storage.Tests;

public sealed class BackupTests
{
    private static CancellationToken Token => TestContext.Current.CancellationToken;

    [Theory]
    [InlineData(-7)]
    [InlineData(-257)]
    [InlineData(-8)]
    public async Task BackupRoundTripPreservesKeyAndRecordsBackupFlags(int algorithm)
    {
        await using var source = await VaultFixture.Create();
        await using var destination = await VaultFixture.Create();
        var rp = new RpFixture();
        var json = JsonNode.Parse(rp.Creation().ToJson())!;
        json["pubKeyCredParams"] = new JsonArray(new JsonObject { ["type"] = "public-key", ["alg"] = algorithm });
        var options = System.Text.Json.JsonSerializer.Deserialize<Fido2NetLib.CredentialCreateOptions>(json.ToJsonString())!;
        var created = await source.Client().RegisterAsync(options.ToJson(), Token);
        var registered = await rp.Register(options, created.ToJson());
        Assert.False(Assert.Single(await source.Vault.FindAsync("example.com", Token)).BackupState);
        var path = Path.Combine(source.DirectoryPath, "test.pskb");
        Assert.Equal(1, await source.Vault.ExportBackupAsync(path, source.Password, destination.Password, Token));
        Assert.True(Assert.Single(await source.Vault.FindAsync("example.com", Token)).BackupState);
        using (var scan = new SecretScan(source))
        {
            scan.AddPassword(destination.Password);
            await scan.CheckDirectory(source.DirectoryPath, Token);
        }
        var result = await destination.Vault.ImportBackupAsync(path, destination.Password, destination.Password, Token);
        Assert.Equal(new VaultImportResult(1, 0), result);
        Assert.Equal(new VaultImportResult(0, 1), await destination.Vault.ImportBackupAsync(path, destination.Password, destination.Password, Token));
        await destination.Reopen(); await destination.Vault.UnlockAsync(destination.Password, Token);
        var request = rp.Request(registered.Id);
        var assertion = await destination.Client().AuthenticateAsync(request.ToJson(), Token);
        Assert.Equal(created.Id, assertion.Id);
        Assert.Equal(0u, (await rp.Verify(request, assertion.ToJson(), registered)).SignCount);
        var bytes = System.Buffers.Text.Base64Url.DecodeFromChars(assertion.Response.AuthenticatorData);
        Assert.Equal(0x18, bytes[32] & 0x18);
        var sourceRequest = rp.Request(registered.Id);
        Assert.Equal(0u, (await rp.Verify(sourceRequest, (await source.Client().AuthenticateAsync(sourceRequest.ToJson(), Token)).ToJson(), registered)).SignCount);
        await destination.Vault.MarkBackupsUnavailableAsync(destination.Password, Token);
        Assert.False(Assert.Single(await destination.Vault.FindAsync("example.com", Token)).BackupState);
    }
}
