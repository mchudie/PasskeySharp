using PasskeySharp.Core;
using PasskeySharp.PortabilityExample;

namespace PasskeySharp.Storage.Tests;

public sealed class AccountFieldStoreTests
{
    private static CancellationToken Token => TestContext.Current.CancellationToken;

    [Fact]
    public async Task RegistrationWaitsForAccountCommitAndReadOnlyAuthenticationNeverSaves()
    {
        string? field = null;
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var commit = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var writes = 0;
        var store = new AccountFieldCredentialStore("example.com", field, async (expected, next, ct) =>
        {
            Assert.Equal(field, expected); entered.SetResult();
            if (!await commit.Task.WaitAsync(ct)) return false;
            field = next; writes++; return true;
        });
        var registration = new SoftwareAuthenticator(store, SyntheticCredentials.Interaction).MakeCredentialAsync(
            new MakeCredentialRequest("example.com", "Example", new PasskeyUser([1], "n", "d"), new byte[32], "https://example.com", [-7]), Token);
        await entered.Task.WaitAsync(Token);
        Assert.False(registration.IsCompleted); Assert.Null(field); Assert.Null(store.Value);
        commit.SetResult(true);
        var registered = await registration;
        Assert.Equal(field, store.Value); Assert.Equal(1, writes);
        var restored = new AccountFieldCredentialStore("example.com", field);
        var assertion = await new SoftwareAuthenticator(restored, SyntheticCredentials.Interaction).GetAssertionAsync(
            new GetAssertionRequest("example.com", new byte[32], "https://example.com", [registered.CredentialId]), Token);
        Assert.Equal(registered.CredentialId, assertion.CredentialId); Assert.Equal(field, restored.Value); Assert.Equal(1, writes);
    }

    [Fact]
    public async Task OptimisticConflictDoesNotPublishAStaleAccountValue()
    {
        string? field = ""; // Legacy blank cells must remain distinguishable from null in compare-and-save.
        ValueTask<bool> Save(string? expected, string next, CancellationToken ct)
        {
            ct.ThrowIfCancellationRequested();
            if (expected != field) return ValueTask.FromResult(false);
            field = next; return ValueTask.FromResult(true);
        }
        var first = new AccountFieldCredentialStore("example.com", field, Save);
        var stale = new AccountFieldCredentialStore("example.com", field, Save);
        using var a = await SyntheticCredentials.CreateAsync(-7, token: Token);
        using var b = await SyntheticCredentials.CreateAsync(-8, token: Token);
        var value = PasskeyData.SerializeUnencrypted(a);
        Assert.True(await first.ImportAsync(value, Token));
        var error = await Assert.ThrowsAsync<PasskeyException>(() => stale.ImportAsync(PasskeyData.SerializeUnencrypted(b), Token).AsTask());
        Assert.Equal(PasskeyError.CredentialChanged, error.Error); Assert.Equal("", stale.Value); Assert.Equal(value, field);
    }

    [Fact]
    public async Task DuplicateImportRetainsBackupStateAndDifferentIdentityIsRejected()
    {
        using var source = await SyntheticCredentials.CreateAsync(-7, token: Token);
        var original = PasskeyData.SerializeUnencrypted(source);
        var store = new AccountFieldCredentialStore("example.com", original);
        using var backedUp = source.WithBackupState(true);
        Assert.False(await store.ImportAsync(PasskeyData.SerializeUnencrypted(backedUp), Token));
        Assert.Equal(original, store.Value);
        using var different = await SyntheticCredentials.CreateAsync(-257, token: Token);
        await Assert.ThrowsAsync<PasskeyException>(() => store.ImportAsync(PasskeyData.SerializeUnencrypted(different), Token).AsTask());
        Assert.Throws<PasskeyException>(() => new AccountFieldCredentialStore("other.example", original));
    }
}
