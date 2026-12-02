using System.Buffers.Binary;
using System.Security.Cryptography;
using PasskeySharp.Core;
using PasskeySharp.Storage.Sqlite;
using PasskeySharp.WebAuthn;

namespace PasskeySharp.Storage.Tests;

public sealed class BackupSecurityTests
{
    private static CancellationToken Token => TestContext.Current.CancellationToken;

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task BackupManagementRequiresFreshVaultPasswordEvenWhenUnlocked(bool importing)
    {
        await using var f = await VaultFixture.Create();
        var path = Path.Combine(f.DirectoryPath, "not-created.pskb");
        var wrong = "incorrect-vault-password".ToCharArray();
        try
        {
            var error = await Assert.ThrowsAsync<VaultException>(async () =>
            {
                if (importing) await f.Vault.ImportBackupAsync(path, wrong, f.Password, Token);
                else await f.Vault.ExportBackupAsync(path, wrong, f.Password, Token);
            });
            Assert.Equal(VaultError.AuthenticationFailed, error.Error);
            Assert.False(File.Exists(path));
            Assert.Empty(await f.Vault.FindAsync("example.com", Token));
        }
        finally { Array.Clear(wrong); }
    }

    [Theory]
    [InlineData("wrong-password")]
    [InlineData("version")]
    [InlineData("kdf")]
    [InlineData("length")]
    [InlineData("ciphertext")]
    [InlineData("mac")]
    [InlineData("truncated")]
    [InlineData("oversized")]
    public async Task MalformedBackupsFailWithoutChangingExistingCredentials(string mutation)
    {
        await using var source = await VaultFixture.Create();
        await using var target = await VaultFixture.Create();
        var rp = new RpFixture();
        var original = await target.Client().RegisterAsync(rp.Creation().ToJson(), Token);
        await source.Client().RegisterAsync(new RpFixture().Creation().ToJson(), Token);
        var path = Path.Combine(source.DirectoryPath, "backup.pskb");
        await source.Vault.ExportBackupAsync(path, source.Password, source.Password, Token);
        var bytes = await File.ReadAllBytesAsync(path, Token);
        if (mutation == "version") bytes[7] = 99;
        if (mutation == "kdf") BinaryPrimitives.WriteInt32BigEndian(bytes.AsSpan(36, 4), int.MaxValue);
        if (mutation == "length") BinaryPrimitives.WriteInt32BigEndian(bytes.AsSpan(8, 4), int.MaxValue);
        if (mutation == "ciphertext") bytes[140] ^= 1;
        if (mutation == "mac") bytes[^1] ^= 1;
        if (mutation == "truncated") bytes = bytes[..^1];
        await File.WriteAllBytesAsync(path, bytes, Token);
        if (mutation == "oversized") { using var stream = File.OpenWrite(path); stream.SetLength(VaultBackupFormat.MaximumBytes + 1L); }
        var password = mutation == "wrong-password" ? "wrong-disposable-password".ToCharArray() : (char[])source.Password.Clone();
        try { await Assert.ThrowsAsync<VaultException>(() => target.Vault.ImportBackupAsync(path, target.Password, password, Token)); }
        finally { Array.Clear(password); }
        Assert.Equal(original.Id, Assert.Single(await target.Vault.FindAsync("example.com", Token)).Id);
        Assert.False(Assert.Single(await target.Vault.FindAsync("example.com", Token)).BackupState);
        Assert.Equal(original.Id, (await target.Client().AuthenticateAsync(rp.Request().ToJson(), Token)).Id);
    }

    [Fact]
    public async Task SameIdDifferentKeyRejectsAnEntireBatchIncludingAnEarlierNewCredential()
    {
        await using var target = await VaultFixture.Create();
        await using var donors = await VaultFixture.Create();
        var original = await target.Client().RegisterAsync(new RpFixture().Creation().ToJson(), Token);
        var first = await donors.Client().RegisterAsync(new RpFixture().Creation().ToJson(), Token);
        var second = await donors.Client().RegisterAsync(new RpFixture().Creation().ToJson(), Token);
        using var identity = await target.Vault.ReadAsync("example.com", original.Id, Token);
        using var newSource = await donors.Vault.ReadAsync("example.com", first.Id, Token);
        using var otherKey = await donors.Vault.ReadAsync("example.com", second.Id, Token);
        using var conflicting = RebindIdentityForTest(identity!, otherKey!);
        var bytes = VaultBackupFormat.Encode([newSource!, conflicting], target.Password, new(), Token);
        var path = Path.Combine(target.DirectoryPath, "conflict.pskb"); await File.WriteAllBytesAsync(path, bytes, Token);
        var error = await Assert.ThrowsAsync<VaultException>(() => target.Vault.ImportBackupAsync(path, target.Password, target.Password, Token));
        Assert.Equal(VaultError.BackupConflict, error.Error);
        Assert.Equal(original.Id, Assert.Single(await target.Vault.FindAsync("example.com", Token)).Id);
        using var after = await target.Vault.ReadAsync("example.com", original.Id, Token);
        Assert.Equal(identity!.ExportSubjectPublicKeyInfo(), after!.ExportSubjectPublicKeyInfo());
    }

    [Fact]
    public async Task ImportDoesNotResurrectAnOlderReplacedAccountCredential()
    {
        await using var f = await VaultFixture.Create();
        var rp = new RpFixture();
        var creation = rp.Creation();
        var oldResponse = await f.Client().RegisterAsync(creation.ToJson(), Token);
        var oldRecord = await rp.Register(creation, oldResponse.ToJson());
        var path = Path.Combine(f.DirectoryPath, "old.pskb"); await f.Vault.ExportBackupAsync(path, f.Password, f.Password, Token);
        var newer = await f.Client().RegisterAsync(rp.Creation().ToJson(), Token);
        var error = await Assert.ThrowsAsync<VaultException>(() => f.Vault.ImportBackupAsync(path, f.Password, f.Password, Token));
        Assert.Equal(VaultError.BackupConflict, error.Error);
        Assert.Equal(newer.Id, Assert.Single(await f.Vault.FindAsync("example.com", Token)).Id);
        await using var empty = await VaultFixture.Create();
        await empty.Vault.ImportBackupAsync(path, empty.Password, f.Password, Token);
        var request = rp.Request(oldRecord.Id);
        var restored = await empty.Client().AuthenticateAsync(request.ToJson(), Token);
        Assert.Equal(oldResponse.Id, restored.Id); // An empty destination cannot know the source later replaced the credential.
        Assert.Equal(0u, (await rp.Verify(request, restored.ToJson(), oldRecord)).SignCount);
    }

    [Fact]
    public async Task CancelledImportRollsBackEveryRecordAndTheHeader()
    {
        await using var source = await VaultFixture.Create();
        await using var target = await VaultFixture.Create();
        await source.Client().RegisterAsync(new RpFixture().Creation().ToJson(), Token);
        var path = Path.Combine(source.DirectoryPath, "cancel.pskb"); await source.Vault.ExportBackupAsync(path, source.Password, source.Password, Token);
        using var cancelled = CancellationTokenSource.CreateLinkedTokenSource(Token);
        var oldView = target.Vault.OpenSession();
        target.Vault.WriteObserver = phase => { if (phase == VaultWritePhase.BeforeCommit) cancelled.Cancel(); };
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => target.Vault.ImportBackupAsync(path, target.Password, source.Password, cancelled.Token));
        target.Vault.WriteObserver = null;
        Assert.Empty(await oldView.Store.FindAsync("example.com", Token));
        Assert.False(oldView.InvalidationToken.IsCancellationRequested);
    }

    [Fact]
    public async Task FailedExportStateCommitLeavesAValidBackupAndConservativeSourceFlags()
    {
        await using var source = await VaultFixture.Create();
        await using var target = await VaultFixture.Create();
        var credential = await source.Client().RegisterAsync(new RpFixture().Creation().ToJson(), Token);
        var path = Path.Combine(source.DirectoryPath, "durable.pskb");
        source.Vault.WriteObserver = phase => { if (phase == VaultWritePhase.BeforeCommit) throw new IOException("Injected commit failure."); };
        var error = await Assert.ThrowsAsync<VaultException>(() => source.Vault.ExportBackupAsync(path, source.Password, target.Password, Token));
        source.Vault.WriteObserver = null;
        Assert.Equal(VaultError.BackupStateNotRecorded, error.Error);
        Assert.True(File.Exists(path));
        Assert.False(Assert.Single(await source.Vault.FindAsync("example.com", Token)).BackupState);
        await target.Vault.ImportBackupAsync(path, target.Password, target.Password, Token);
        Assert.Equal(credential.Id, Assert.Single(await target.Vault.FindAsync("example.com", Token)).Id);
        await Assert.ThrowsAsync<IOException>(() => source.Vault.ExportBackupAsync(path, source.Password, target.Password, Token));
    }

    [Fact]
    public async Task CompletedBackupInvalidatesPendingCeremoniesAndDoesNotLeakSecrets()
    {
        await using var f = await VaultFixture.Create();
        var rp = new RpFixture(); await f.Client().RegisterAsync(rp.Creation().ToJson(), Token);
        var entered = new TaskCompletionSource<UserInteractionRequest>(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource<UserInteractionResult>(TaskCreationOptions.RunContinuationsAsynchronously);
        var client = new PasskeyClient(f.Vault, new FixedClientContextProvider("https://login.example.com"),
            new CallbackUserInteraction((request, _) => { entered.SetResult(request); return new(release.Task); }));
        var signing = client.AuthenticateAsync(rp.Request().ToJson(), Token);
        var prompt = await entered.Task.WaitAsync(TimeSpan.FromSeconds(10), Token);
        var path = Path.Combine(f.DirectoryPath, "secrets.pskb");
        await f.Vault.ExportBackupAsync(path, f.Password, f.Password, Token);
        release.SetResult(new(prompt.OperationId, true, true, true));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => signing);
        using var scan = new SecretScan(f); await scan.CheckDirectory(f.DirectoryPath, Token);
    }

    // Authenticated but conflicting input: keep the original ID/account metadata and use a different valid key.
    private static CredentialSource RebindIdentityForTest(CredentialSource identity, CredentialSource donor)
    {
        var key = RandomNumberGenerator.GetBytes(32); byte[] context = [7, 8, 9];
        var old = identity.ProtectForStorage(key, context); var other = donor.ProtectForStorage(key, context);
        var envelope = other.Secret; var plaintext = new byte[envelope.Length - 29];
        byte[] Aad(byte[] metadata) => [.. "PasskeySharp.Credential.v1/private-key\0"u8, .. context, .. SHA256.HashData(metadata)];
        try
        {
            using var aes = new AesGcm(key, 16);
            aes.Decrypt(envelope.AsSpan(1, 12), envelope.AsSpan(29), envelope.AsSpan(13, 16), plaintext, Aad(other.Metadata));
            var replacement = new byte[29 + plaintext.Length]; replacement[0] = 1;
            RandomNumberGenerator.Fill(replacement.AsSpan(1, 12));
            aes.Encrypt(replacement.AsSpan(1, 12), plaintext, replacement.AsSpan(29), replacement.AsSpan(13, 16), Aad(old.Metadata));
            return CredentialSource.FromProtectedStorage(new(old.Metadata, replacement), key, context);
        }
        finally { CryptographicOperations.ZeroMemory(key); CryptographicOperations.ZeroMemory(plaintext); }
    }
}
