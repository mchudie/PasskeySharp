using System.Security.Cryptography;
using System.Text.Json.Nodes;
using Microsoft.Data.Sqlite;
using PasskeySharp.Core;
using PasskeySharp.Storage.Sqlite;
using PasskeySharp.WebAuthn;

namespace PasskeySharp.Storage.Tests;

public sealed class VaultLifecycleTests
{
    private static CancellationToken Token => TestContext.Current.CancellationToken;

    [Fact]
    public async Task RegistrationSurvivesDisposeReopenAndRealPasswordVerification()
    {
        await using var f = await VaultFixture.Create();
        var rp = new RpFixture();
        var options = rp.Creation();
        var response = await f.Client().RegisterAsync(options.ToJson(), Token);
        var record = await rp.Register(options, response.ToJson());
        await f.Reopen();
        Assert.False(f.Vault.IsUnlocked);
        await Assert.ThrowsAsync<VaultException>(() => f.Client().AuthenticateAsync(rp.Request(record.Id).ToJson(), Token));
        await f.Vault.UnlockAsync(f.Password, Token);
        var request = rp.Request(record.Id);
        var assertion = await f.Client().AuthenticateAsync(request.ToJson(), Token);
        Assert.Equal(0u, (await rp.Verify(request, assertion.ToJson(), record)).SignCount);
        Assert.Equal(response.Id, assertion.Id);
        Assert.True((System.Buffers.Text.Base64Url.DecodeFromChars(assertion.Response.AuthenticatorData)[32] & 4) != 0);
    }

    [Fact]
    public async Task WrongPasswordAndMissingFileNeverInitializeOrOverwrite()
    {
        await using var f = await VaultFixture.Create();
        await f.Reopen();
        var before = SHA256.HashData(await File.ReadAllBytesAsync(f.Path, Token));
        var wrong = "not-the-correct-password".ToCharArray();
        var error = await Assert.ThrowsAsync<VaultException>(() => f.Vault.UnlockAsync(wrong, Token));
        Assert.Equal(VaultError.AuthenticationFailed, error.Error);
        Assert.False(f.Vault.IsUnlocked);
        Assert.Equal(before, SHA256.HashData(await File.ReadAllBytesAsync(f.Path, Token)));
        var missing = Path.Combine(f.DirectoryPath, "missing.db");
        await Assert.ThrowsAsync<FileNotFoundException>(() => SqliteCredentialStore.OpenAsync(missing, cancellationToken: Token));
        Assert.False(File.Exists(missing));
        await Assert.ThrowsAsync<IOException>(() => SqliteCredentialStore.CreateAsync(f.Path, f.Password, cancellationToken: Token));
        Assert.Equal(before, SHA256.HashData(await File.ReadAllBytesAsync(f.Path, Token)));
        Array.Clear(wrong);
    }

    [Fact]
    public async Task WrongPasswordCannotSetUvAndImmediateRetryIsThrottled()
    {
        await using var f = await VaultFixture.Create();
        var rp = new RpFixture();
        var bad = "incorrect-local-password".ToCharArray();
        var denied = await Assert.ThrowsAsync<PasskeyException>(() => f.Client(verificationPassword: bad).RegisterAsync(rp.Creation().ToJson(), Token));
        Assert.Equal(PasskeyError.NotAllowed, denied.Error);
        Assert.Empty(await f.Vault.FindAsync("example.com", Token));
        var retry = await Assert.ThrowsAsync<VaultException>(() => f.Vault.VerifyPasswordAsync(f.Password, Token));
        Assert.Equal(VaultError.RateLimited, retry.Error);
        Array.Clear(bad);
    }

    [Fact]
    public async Task LockInvalidatesAnApprovalEvenAfterReunlock()
    {
        await using var f = await VaultFixture.Create();
        var rp = new RpFixture();
        var entered = new TaskCompletionSource<UserInteractionRequest>(TaskCreationOptions.RunContinuationsAsynchronously);
        var pending = new TaskCompletionSource<UserInteractionResult>(TaskCreationOptions.RunContinuationsAsynchronously);
        var client = new PasskeyClient(f.Vault, new FixedClientContextProvider("https://login.example.com"),
            new CallbackUserInteraction((request, _) => { entered.SetResult(request); return new(pending.Task); }));
        var creation = client.RegisterAsync(rp.Creation().ToJson(), Token);
        var prompt = await entered.Task.WaitAsync(TimeSpan.FromSeconds(5), Token);
        await f.Vault.LockAsync(Token);
        await f.Vault.UnlockAsync(f.Password, Token);
        pending.SetResult(new(prompt.OperationId, true, true, true));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => creation);
        Assert.Empty(await f.Vault.FindAsync("example.com", Token));
    }

    [Fact]
    public async Task SessionViewsCannotWriteAfterLockAndReunlock()
    {
        await using var f = await VaultFixture.Create();
        var old = f.Vault.OpenSession();
        await f.Vault.LockAsync(Token);
        await f.Vault.UnlockAsync(f.Password, Token);
        var error = await Assert.ThrowsAsync<VaultException>(() => old.Store.FindAsync("example.com", Token).AsTask());
        Assert.Equal(VaultError.SessionChanged, error.Error);
        Assert.True(old.InvalidationToken.IsCancellationRequested);
    }

    [Fact]
    public async Task IdleTimeoutActuallyClearsSession()
    {
        await using var f = await VaultFixture.Create(new SqliteVaultOptions { IdleTimeout = TimeSpan.FromMilliseconds(150) });
        await Task.Delay(400, Token);
        for (var retry = 0; retry < 100 && f.Vault.IsUnlocked; retry++) await Task.Delay(50, Token);
        Assert.False(f.Vault.IsUnlocked);
        var error = await Assert.ThrowsAsync<VaultException>(() => f.Vault.FindAsync("example.com", Token).AsTask());
        Assert.Equal(VaultError.Locked, error.Error);
    }

    [Fact]
    public async Task PasswordChangePreservesCredentialsAndInvalidatesOtherHandles()
    {
        await using var f = await VaultFixture.Create();
        var rp = new RpFixture();
        var options = rp.Creation();
        var response = await f.Client().RegisterAsync(options.ToJson(), Token);
        var registered = await rp.Register(options, response.ToJson());
        await using var second = await SqliteCredentialStore.OpenAsync(f.Path, cancellationToken: Token);
        await second.UnlockAsync(f.Password, Token);
        var newPassword = ("new-test-password-" + Guid.NewGuid()).ToCharArray();
        await f.Vault.ChangePasswordAsync(f.Password, newPassword, Token);
        Assert.False(f.Vault.IsUnlocked);
        var stale = await Assert.ThrowsAsync<VaultException>(() => second.FindAsync("example.com", Token).AsTask());
        Assert.Equal(VaultError.SessionChanged, stale.Error);
        await f.Reopen();
        await Assert.ThrowsAsync<VaultException>(() => f.Vault.UnlockAsync(f.Password, Token));
        await f.Reopen();
        await f.Vault.UnlockAsync(newPassword, Token);
        var request = rp.Request(registered.Id);
        var assertion = await f.Client(verificationPassword: newPassword).AuthenticateAsync(request.ToJson(), Token);
        await rp.Verify(request, assertion.ToJson(), registered);
        Array.Clear(newPassword);
    }

    [Fact]
    public async Task DeleteDuringConfirmationInvalidatesSelectedCredential()
    {
        await using var f = await VaultFixture.Create();
        var rp = new RpFixture();
        var response = await f.Client().RegisterAsync(rp.Creation().ToJson(), Token);
        var callback = new CallbackUserInteraction(async (request, ct) =>
        {
            Assert.True(await f.Vault.DeleteAsync("example.com", response.Id, ct));
            return new(request.OperationId, true, true, true);
        });
        var client = new PasskeyClient(f.Vault, new FixedClientContextProvider("https://login.example.com"), callback);
        var error = await Assert.ThrowsAsync<PasskeyException>(() => client.AuthenticateAsync(rp.Request().ToJson(), Token));
        Assert.Equal(PasskeyError.CredentialChanged, error.Error);
    }

    [Fact]
    public async Task ReplacementDuringConfirmationDoesNotAuthorizeTheNewKey()
    {
        await using var f = await VaultFixture.Create();
        var rp = new RpFixture();
        var original = await f.Client().RegisterAsync(rp.Creation().ToJson(), Token);
        string? replacement = null;
        var interaction = new VaultUserInteraction(f.Vault, new CallbackUserInteraction(async (request, ct) =>
        {
            replacement = (await f.Client().RegisterAsync(rp.Creation().ToJson(), ct)).Id;
            return new(request.OperationId, true, true, false);
        }), (_, _) => ValueTask.FromResult<char[]?>((char[])f.Password.Clone()));
        var client = new PasskeyClient(f.Vault, new FixedClientContextProvider("https://login.example.com"), interaction);
        var error = await Assert.ThrowsAsync<PasskeyException>(() => client.AuthenticateAsync(rp.Request().ToJson(), Token));
        Assert.Equal(PasskeyError.CredentialChanged, error.Error);
        Assert.NotEqual(original.Id, replacement);
        Assert.Equal(replacement, Assert.Single(await f.Vault.FindAsync("example.com", Token)).Id);
    }

    [Fact]
    public async Task ConcurrentTasksKeepAccountsSeparateAndRespectExcludes()
    {
        await using var f = await VaultFixture.Create();
        var registrations = Enumerable.Range(0, 4).Select(_ => Task.Run(async () =>
            await f.Client().RegisterAsync(new RpFixture().Creation().ToJson(), Token), Token)).ToArray();
        var created = await Task.WhenAll(registrations);
        Assert.Equal(4, (await f.Vault.FindAsync("example.com", Token)).Count);
        Assert.Equal(4, created.Select(c => c.Id).Distinct().Count());
        var options = JsonNode.Parse(new RpFixture().Creation().ToJson())!;
        options["excludeCredentials"] = new JsonArray(new JsonObject { ["type"] = "public-key", ["id"] = created[0].Id });
        var rejected = await Assert.ThrowsAsync<PasskeyException>(() => f.Client().RegisterAsync(options.ToJsonString(), Token));
        Assert.Equal(PasskeyError.CredentialExcluded, rejected.Error);
        Assert.Equal(4, (await f.Vault.FindAsync("example.com", Token)).Count);
    }

    [Fact]
    public async Task ConsoleConsentAndPasswordVerifierComposeWithoutClaimingClickIsUv()
    {
        await using var f = await VaultFixture.Create();
        var rp = new RpFixture();
        using var input = new StringReader("yes\nyes\n"); // Simulated terminal input is confined to tests.
        using var output = new StringWriter();
        var promptCount = 0;
        char[]? handedOff = null;
        var interaction = new VaultUserInteraction(f.Vault,
            new PasskeySharp.SdkExample.ConsoleConsent(input, output, verificationHandledSeparately: true),
            (_, _) => { promptCount++; handedOff = (char[])f.Password.Clone(); return ValueTask.FromResult<char[]?>(handedOff); });
        var client = new PasskeyClient(f.Vault, new FixedClientContextProvider("https://login.example.com"), interaction);
        var options = rp.Creation();
        var response = await client.RegisterAsync(options.ToJson(), Token);
        var record = await rp.Register(options, response.ToJson());
        var request = rp.Request();
        await rp.Verify(request, (await client.AuthenticateAsync(request.ToJson(), Token)).ToJson(), record);
        Assert.Equal(2, promptCount);
        Assert.All(handedOff!, c => Assert.Equal('\0', c));
        Assert.Contains("Type yes", output.ToString());
    }

    [Fact]
    public async Task ExcludedCredentialInsertedDuringConsentIsRejectedAtCommit()
    {
        await using var f = await VaultFixture.Create();
        var rp = new RpFixture();
        var original = await f.Client().RegisterAsync(rp.Creation().ToJson(), Token);
        using var saved = await f.Vault.ReadAsync("example.com", original.Id, Token);
        Assert.NotNull(saved);
        Assert.True(await f.Vault.DeleteAsync("example.com", original.Id, Token));
        await using var second = await SqliteCredentialStore.OpenAsync(f.Path, cancellationToken: Token);
        await second.UnlockAsync(f.Password, Token);
        var consent = new CallbackUserInteraction(async (request, ct) =>
        {
            await second.SaveAsync(saved, [], ct); // Another connection commits after the candidate query.
            return new(request.OperationId, true, true, false);
        });
        var client = new PasskeyClient(f.Vault, new FixedClientContextProvider("https://login.example.com"),
            new VaultUserInteraction(f.Vault, consent, (_, _) => ValueTask.FromResult<char[]?>((char[])f.Password.Clone())));
        var options = JsonNode.Parse(new RpFixture().Creation().ToJson())!;
        options["excludeCredentials"] = new JsonArray(new JsonObject { ["type"] = "public-key", ["id"] = original.Id });
        var error = await Assert.ThrowsAsync<PasskeyException>(() => client.RegisterAsync(options.ToJsonString(), Token));
        Assert.Equal(PasskeyError.CredentialExcluded, error.Error);
        Assert.Equal(original.Id, Assert.Single(await f.Vault.FindAsync("example.com", Token)).Id);
    }


    [Fact]
    public async Task PersistentDiscoverySeparatesAccountsAndRpsAndVerifiesTheChosenAccount()
    {
        await using var f = await VaultFixture.Create();
        var alice = new RpFixture(); var bob = new RpFixture();
        var aOptions = alice.Creation(); var bOptions = bob.Creation();
        await alice.Register(aOptions, (await f.Client().RegisterAsync(aOptions.ToJson(), Token)).ToJson());
        var bResponse = await f.Client().RegisterAsync(bOptions.ToJson(), Token);
        var bRecord = await bob.Register(bOptions, bResponse.ToJson());
        var foreign = new RpFixture("example.net", "https://login.example.net");
        await f.Client("https://login.example.net").RegisterAsync(foreign.Creation().ToJson(), Token);
        await f.Reopen();
        await f.Vault.UnlockAsync(f.Password, Token);
        var consent = new TestConsent { Selected = bResponse.Id };
        var client = new PasskeyClient(f.Vault, new FixedClientContextProvider("https://login.example.com"),
            new VaultUserInteraction(f.Vault, consent, (_, _) => ValueTask.FromResult<char[]?>((char[])f.Password.Clone())));
        var request = bob.Request();
        var response = await client.AuthenticateAsync(request.ToJson(), Token);
        await bob.Verify(request, response.ToJson(), bRecord);
        Assert.Equal(bResponse.Id, response.Id);
        Assert.Equal(2, (await f.Vault.FindAsync("example.com", Token)).Count);
        Assert.Single(await f.Vault.FindAsync("example.net", Token));
    }

    [Fact]
    public async Task DefaultKdfCostAndTimingsAreRecordedWithoutSecrets()
    {
        var stopwatch = System.Diagnostics.Stopwatch.StartNew();
        await using var f = await VaultFixture.Create();
        var createMs = stopwatch.Elapsed.TotalMilliseconds;
        await f.Reopen();
        stopwatch.Restart();
        await f.Vault.UnlockAsync(f.Password, Token);
        var unlockMs = stopwatch.Elapsed.TotalMilliseconds;
        stopwatch.Restart();
        Assert.True(await f.Vault.VerifyPasswordAsync(f.Password, Token));
        var verifyMs = stopwatch.Elapsed.TotalMilliseconds;
        var result = new { algorithm = "Argon2id v1.3", memoryKiB = 65536, iterations = 3, parallelism = 4,
            createMs, unlockMs, verifyMs, framework = System.Runtime.InteropServices.RuntimeInformation.FrameworkDescription };
        await File.WriteAllTextAsync(Path.Combine(f.DirectoryPath, "kdf-benchmark.json"),
            System.Text.Json.JsonSerializer.Serialize(result, new System.Text.Json.JsonSerializerOptions { WriteIndented = true }), Token);
    }

    [Fact]
    public async Task ReadOnlyAndInjectedFailureLeaveExistingRecordsUsable()
    {
        await using var f = await VaultFixture.Create();
        var rp = new RpFixture();
        var created = await f.Client().RegisterAsync(rp.Creation().ToJson(), Token);
        await using var readOnly = await SqliteCredentialStore.OpenAsync(f.Path, new SqliteVaultOptions { ReadOnly = true }, Token);
        await readOnly.UnlockAsync(f.Password, Token);
        var view = new PasskeyClient(readOnly, new FixedClientContextProvider("https://login.example.com"),
            new VaultUserInteraction(readOnly, new TestConsent(), (_, _) => ValueTask.FromResult<char[]?>((char[])f.Password.Clone())));
        await Assert.ThrowsAsync<SqliteException>(() => view.RegisterAsync(rp.Creation().ToJson(), Token));
        f.Vault.WriteObserver = phase => { if (phase == VaultWritePhase.BeforeCommit) throw new IOException("Injected pre-commit failure."); };
        await Assert.ThrowsAsync<IOException>(() => f.Client().RegisterAsync(rp.Creation().ToJson(), Token));
        f.Vault.WriteObserver = null;
        Assert.Equal(created.Id, Assert.Single(await f.Vault.FindAsync("example.com", Token)).Id);
        Assert.Equal(created.Id, (await f.Client().AuthenticateAsync(rp.Request().ToJson(), Token)).Id);
    }
}
