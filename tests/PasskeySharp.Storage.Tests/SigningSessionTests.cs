using PasskeySharp.Core;
using PasskeySharp.Storage.Sqlite;
using PasskeySharp.WebAuthn;

namespace PasskeySharp.Storage.Tests;

public sealed class SigningSessionTests
{
    private static CancellationToken Token => TestContext.Current.CancellationToken;

    [Theory]
    [InlineData("lock")]
    [InlineData("unlock")]
    [InlineData("change-password")]
    [InlineData("other-change-password")]
    [InlineData("other-delete")]
    public async Task RevocationAfterPasswordVerificationAndKeyReadPreventsSigning(string change)
    {
        await using var f = await VaultFixture.Create();
        var rp = new RpFixture();
        var created = await f.Client().RegisterAsync(rp.Creation().ToJson(), Token);
        await using var other = await SqliteCredentialStore.OpenAsync(f.Path, cancellationToken: Token);
        await other.UnlockAsync(f.Password, Token);
        var newPassword = "disposable-new-test-password".ToCharArray();
        var passwordVerified = false;
        var acquired = false;
        var realInteraction = new VaultUserInteraction(f.Vault, new TestConsent(), (_, _) => ValueTask.FromResult<char[]?>((char[])f.Password.Clone()));
        var interaction = new CallbackUserInteraction(async (request, ct) =>
        {
            var result = await realInteraction.AuthorizeAsync(request, ct);
            passwordVerified = result.UserVerified;
            return result;
        });
        f.Vault.CredentialUseObserver = phase =>
        {
            if (phase == CredentialUsePhase.Acquired) { acquired = true; return; }
            Assert.True(passwordVerified); // This checkpoint is after actual UV AND private-key restore.
            switch (change)
            {
                case "lock": f.Vault.LockAsync(Token).GetAwaiter().GetResult(); break;
                case "unlock": f.Vault.UnlockAsync(f.Password, Token).GetAwaiter().GetResult(); break;
                case "change-password": f.Vault.ChangePasswordAsync(f.Password, newPassword, Token).GetAwaiter().GetResult(); break;
                case "other-change-password": other.ChangePasswordAsync(f.Password, newPassword, Token).GetAwaiter().GetResult(); break;
                case "other-delete": other.DeleteAsync("example.com", created.Id, Token).GetAwaiter().GetResult(); break;
            }
        };
        try
        {
            var client = new PasskeyClient(f.Vault, new FixedClientContextProvider("https://login.example.com"), interaction);
            var error = await Record.ExceptionAsync(() => client.AuthenticateAsync(rp.Request().ToJson(), Token));
            Assert.NotNull(error);
            Assert.True(error is OperationCanceledException or VaultException or PasskeyException);
            Assert.False(acquired);
        }
        finally { Array.Clear(newPassword); }
    }

    [Fact]
    public async Task LockWaitsForAnAcquiredShortSigningLease()
    {
        await using var f = await VaultFixture.Create();
        var rp = new RpFixture();
        var options = rp.Creation();
        var record = await rp.Register(options, (await f.Client().RegisterAsync(options.ToJson(), Token)).ToJson());
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        using var release = new ManualResetEventSlim();
        f.Vault.CredentialUseObserver = phase =>
        {
            if (phase != CredentialUsePhase.Acquired) return;
            entered.SetResult();
            Assert.True(release.Wait(TimeSpan.FromSeconds(10), Token));
        };
        var request = rp.Request();
        var signing = Task.Run(() => f.Client().AuthenticateAsync(request.ToJson(), Token), Token);
        await entered.Task.WaitAsync(TimeSpan.FromSeconds(10), Token);
        var locking = f.Vault.LockAsync(Token);
        try { Assert.False(locking.IsCompleted); }
        finally { release.Set(); }
        try { await rp.Verify(request, (await signing).ToJson(), record); }
        catch (OperationCanceledException) { } // The final SDK token check may observe the immediately following lock.
        await locking;
        Assert.False(f.Vault.IsUnlocked);
    }

    [Fact]
    public async Task ReadOnlyVaultCanAuthenticateWithTheGuard()
    {
        await using var f = await VaultFixture.Create();
        var rp = new RpFixture();
        var options = rp.Creation();
        var record = await rp.Register(options, (await f.Client().RegisterAsync(options.ToJson(), Token)).ToJson());
        await using var readOnly = await SqliteCredentialStore.OpenAsync(f.Path, new SqliteVaultOptions { ReadOnly = true }, Token);
        await readOnly.UnlockAsync(f.Password, Token);
        var client = new PasskeyClient(readOnly, new FixedClientContextProvider("https://login.example.com"),
            new VaultUserInteraction(readOnly, new TestConsent(), (_, _) => ValueTask.FromResult<char[]?>((char[])f.Password.Clone())));
        var request = rp.Request();
        await rp.Verify(request, (await client.AuthenticateAsync(request.ToJson(), Token)).ToJson(), record);
    }

    [Fact]
    public async Task ReadOnlyLeaseDiscardsSignatureIfAnotherHandleChangesThePassword()
    {
        await using var f = await VaultFixture.Create();
        var rp = new RpFixture();
        await f.Client().RegisterAsync(rp.Creation().ToJson(), Token);
        await using var readOnly = await SqliteCredentialStore.OpenAsync(f.Path, new SqliteVaultOptions { ReadOnly = true }, Token);
        await readOnly.UnlockAsync(f.Password, Token);
        var next = "new-disposable-password".ToCharArray();
        readOnly.CredentialUseObserver = phase =>
        {
            if (phase == CredentialUsePhase.Acquired) f.Vault.ChangePasswordAsync(f.Password, next, Token).GetAwaiter().GetResult();
        };
        try
        {
            var client = new PasskeyClient(readOnly, new FixedClientContextProvider("https://login.example.com"),
                new VaultUserInteraction(readOnly, new TestConsent(), (_, _) => ValueTask.FromResult<char[]?>((char[])f.Password.Clone())));
            var error = await Assert.ThrowsAsync<VaultException>(() => client.AuthenticateAsync(rp.Request().ToJson(), Token));
            Assert.Equal(VaultError.SessionChanged, error.Error);
            Assert.False(readOnly.IsUnlocked);
        }
        finally { Array.Clear(next); }
    }
}
