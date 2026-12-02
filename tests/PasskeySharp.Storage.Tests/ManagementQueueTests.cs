using PasskeySharp.Storage.Sqlite;
using PasskeySharp.Core;

namespace PasskeySharp.Storage.Tests;

public sealed class ManagementQueueTests
{
    private static CancellationToken Token => TestContext.Current.CancellationToken;

    [Theory]
    [InlineData("export")]
    [InlineData("import")]
    [InlineData("forget")]
    [InlineData("upgrade")]
    [InlineData("password")]
    [InlineData("export-one")]
    [InlineData("import-one")]
    [InlineData("state-one")]
    public async Task QueuedManagementCannotAdoptAReopenedSession(string operation)
    {
        await using var f = await VaultFixture.Create();
        var created = await f.Client().RegisterAsync(new RpFixture().Creation().ToJson(), Token);
        var backup = Path.Combine(f.DirectoryPath, "existing.pskb");
        var destination = Path.Combine(f.DirectoryPath, "must-not-exist.pskb");
        await f.Vault.ExportBackupAsync(backup, f.Password, f.Password, Token);
        using var importSource = PasskeyData.DeserializeUnencrypted(await f.Vault.ExportCredentialUnencryptedAsync("example.com", created.Id, f.Password, Token));
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        using var release = new ManualResetEventSlim();
        var first = 0;
        f.Vault.WriteObserver = phase =>
        {
            if (phase != VaultWritePhase.BeforeCommit || Interlocked.Exchange(ref first, 1) != 0) return;
            entered.TrySetResult();
            if (!release.Wait(TimeSpan.FromSeconds(15), Token)) throw new TimeoutException("Test write was not released.");
        };
        var newPassword = "new-disposable-queue-password".ToCharArray();
        try
        {
            var heldWrite = Task.Run(() => f.Vault.DeleteAsync("example.com", created.Id, Token), Token);
            Task pending;
            Task locking;
            Task unlocking;
            try
            {
                await entered.Task.WaitAsync(TimeSpan.FromSeconds(15), Token);
                locking = f.Vault.LockAsync(Token);
                unlocking = f.Vault.UnlockAsync(f.Password, Token);
                // All calls enter while the original session is still unlocked, but wait behind lock/unlock.
                pending = operation switch
                {
                    "export" => f.Vault.ExportBackupAsync(destination, f.Password, f.Password, Token),
                    "import" => f.Vault.ImportBackupAsync(backup, f.Password, f.Password, Token),
                    "forget" => f.Vault.MarkBackupsUnavailableAsync(f.Password, Token),
                    "upgrade" => f.Vault.UpgradeAsync(f.Password, Token),
                    "export-one" => f.Vault.ExportCredentialUnencryptedAsync("example.com", created.Id, f.Password, Token),
                    "import-one" => f.Vault.ImportCredentialAsync(importSource, f.Password, Token),
                    "state-one" => f.Vault.SetCredentialBackupStateAsync("example.com", created.Id, true, f.Password, Token),
                    _ => f.Vault.ChangePasswordAsync(f.Password, newPassword, Token)
                };
            }
            finally { release.Set(); }
            Assert.True(await heldWrite);
            await locking; await unlocking;
            var error = await Record.ExceptionAsync(() => pending);
            Assert.True(error is OperationCanceledException or VaultException { Error: VaultError.SessionChanged or VaultError.Locked },
                "The queued call must reject its expired session instead of running in the new session.");
            Assert.False(File.Exists(destination));
            Assert.Empty(await f.Vault.FindAsync("example.com", Token));
            Assert.True(await f.Vault.VerifyPasswordAsync(f.Password, Token));
        }
        finally { Array.Clear(newPassword); }
    }
}
