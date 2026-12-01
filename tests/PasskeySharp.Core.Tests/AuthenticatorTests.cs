using System.Buffers.Text;
using System.Security.Cryptography;
using PasskeySharp.Core;

namespace PasskeySharp.Core.Tests;

public sealed class AuthenticatorTests
{
    [Fact]
    public async Task MissingInteractionDeniesCreationAndDoesNotWrite()
    {
        using var store = new InMemoryCredentialStore();
        var error = await Assert.ThrowsAsync<PasskeyException>(() => new SoftwareAuthenticator(store).MakeCredentialAsync(Requests.Create(), TestContext.Current.CancellationToken));
        Assert.Equal(PasskeyError.NotAllowed, error.Error);
        Assert.Empty(await store.FindAsync("example.com", TestContext.Current.CancellationToken));
    }

    [Theory]
    [InlineData(false, true, false, false)]
    [InlineData(true, false, true, false)]
    [InlineData(true, true, false, true)]
    public async Task ConsentPresenceAndRequiredVerificationAreEnforced(bool consent, bool presence, bool verified, bool required)
    {
        using var store = new InMemoryCredentialStore();
        var user = new TestInteraction { Consent = consent, Presence = presence, Verified = verified };
        var auth = new SoftwareAuthenticator(store, user);
        var error = await Assert.ThrowsAsync<PasskeyException>(() => auth.MakeCredentialAsync(Requests.Create(
            uv: required ? UserVerificationRequirement.Required : UserVerificationRequirement.Preferred), TestContext.Current.CancellationToken));
        Assert.Equal(PasskeyError.NotAllowed, error.Error);
        Assert.Empty(await store.FindAsync("example.com", TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task ExcludedCredentialIsNeverReplacedEvenWhenUserApproves()
    {
        using var store = new InMemoryCredentialStore();
        var user = new TestInteraction();
        var auth = new SoftwareAuthenticator(store, user);
        var first = await auth.MakeCredentialAsync(Requests.Create(), TestContext.Current.CancellationToken);
        var error = await Assert.ThrowsAsync<PasskeyException>(() => auth.MakeCredentialAsync(Requests.Create(exclude: [first.CredentialId]), TestContext.Current.CancellationToken));
        Assert.Equal(PasskeyError.CredentialExcluded, error.Error);
        Assert.Equal(CeremonyKind.ExcludedCredential, user.Requests.Last().Kind);
        Assert.Equal(first.CredentialId, Assert.Single(await store.FindAsync("example.com", TestContext.Current.CancellationToken)).Id);
        Assert.Equal(first.CredentialId, (await auth.GetAssertionAsync(Requests.Get(allow: [first.CredentialId]), TestContext.Current.CancellationToken)).CredentialId);
    }

    [Fact]
    public async Task ExclusionDeclinedDoesNotDiscloseExcludedError()
    {
        using var store = new InMemoryCredentialStore();
        var user = new TestInteraction();
        var auth = new SoftwareAuthenticator(store, user);
        var first = await auth.MakeCredentialAsync(Requests.Create(), TestContext.Current.CancellationToken);
        user.Consent = false;
        var error = await Assert.ThrowsAsync<PasskeyException>(() => auth.MakeCredentialAsync(Requests.Create(exclude: [first.CredentialId]), TestContext.Current.CancellationToken));
        Assert.Equal(PasskeyError.NotAllowed, error.Error);
        Assert.Single(await store.FindAsync("example.com", TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task AllowListMismatchDoesNotFallBackAndWrongRpCannotUseCredential()
    {
        using var store = new InMemoryCredentialStore();
        var auth = new SoftwareAuthenticator(store, new TestInteraction());
        var created = await auth.MakeCredentialAsync(Requests.Create(), TestContext.Current.CancellationToken);
        var wrongId = Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(32));
        var mismatch = await Assert.ThrowsAsync<PasskeyException>(() => auth.GetAssertionAsync(Requests.Get(allow: [wrongId]), TestContext.Current.CancellationToken));
        var wrongRp = await Assert.ThrowsAsync<PasskeyException>(() => auth.GetAssertionAsync(Requests.Get("other.com", [created.CredentialId]), TestContext.Current.CancellationToken));
        Assert.Equal(PasskeyError.NoCredentials, mismatch.Error);
        Assert.Equal(PasskeyError.NoCredentials, wrongRp.Error);
        Assert.Null(await store.ReadAsync("other.com", created.CredentialId, TestContext.Current.CancellationToken));
        Assert.Empty(await store.FindAsync("other.com", TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task DiscoverableSelectionIsExplicitAndScoped()
    {
        using var store = new InMemoryCredentialStore();
        var user = new TestInteraction();
        var auth = new SoftwareAuthenticator(store, user);
        var first = await auth.MakeCredentialAsync(Requests.Create(user: 1), TestContext.Current.CancellationToken);
        var second = await auth.MakeCredentialAsync(Requests.Create(user: 2), TestContext.Current.CancellationToken);
        await auth.MakeCredentialAsync(Requests.Create("other.com", 3), TestContext.Current.CancellationToken);
        var noChoice = await Assert.ThrowsAsync<PasskeyException>(() => auth.GetAssertionAsync(Requests.Get(), TestContext.Current.CancellationToken));
        Assert.Equal(PasskeyError.NotAllowed, noChoice.Error);
        user.SelectId = second.CredentialId;
        var result = await auth.GetAssertionAsync(Requests.Get(), TestContext.Current.CancellationToken);
        Assert.Equal(second.CredentialId, result.CredentialId);
        Assert.Equal(new byte[] { 2 }, result.UserHandle);
        Assert.Equal(2, user.Requests.Last().Candidates.Count);
        Assert.All(user.Requests.Last().Candidates, c => Assert.Equal("example.com", c.RpId));
        user.SelectId = first.CredentialId;
        await Assert.ThrowsAsync<PasskeyException>(() => auth.GetAssertionAsync(Requests.Get(allow: [second.CredentialId]), TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task NonDiscoverableCredentialRequiresAnAllowList()
    {
        using var store = new InMemoryCredentialStore();
        using var source = CredentialSource.Generate("example.com", new PasskeyUser([1], "one", "One"), discoverable: false);
        await store.SaveAsync(source, [], TestContext.Current.CancellationToken);
        var auth = new SoftwareAuthenticator(store, new TestInteraction());
        var missing = await Assert.ThrowsAsync<PasskeyException>(() => auth.GetAssertionAsync(Requests.Get(), TestContext.Current.CancellationToken));
        Assert.Equal(PasskeyError.NoCredentials, missing.Error);
        Assert.Equal(source.Info.Id, (await auth.GetAssertionAsync(Requests.Get(allow: [source.Info.Id]), TestContext.Current.CancellationToken)).CredentialId);
    }

    [Fact]
    public async Task ReplacingSameRpUserPreservesOtherAccounts()
    {
        using var store = new InMemoryCredentialStore();
        var auth = new SoftwareAuthenticator(store, new TestInteraction());
        var old = await auth.MakeCredentialAsync(Requests.Create(user: 1), TestContext.Current.CancellationToken);
        var other = await auth.MakeCredentialAsync(Requests.Create(user: 2), TestContext.Current.CancellationToken);
        var replacement = await auth.MakeCredentialAsync(Requests.Create(user: 1), TestContext.Current.CancellationToken);
        Assert.NotEqual(old.CredentialId, replacement.CredentialId);
        Assert.Null(await store.ReadAsync("example.com", old.CredentialId, TestContext.Current.CancellationToken));
        Assert.Equal(2, (await store.FindAsync("example.com", TestContext.Current.CancellationToken)).Count);
        Assert.Equal(other.CredentialId, (await auth.GetAssertionAsync(Requests.Get(allow: [other.CredentialId]), TestContext.Current.CancellationToken)).CredentialId);
    }

    [Fact]
    public async Task SaveAtomicallyRechecksExcludesAndReplacementIsSafe()
    {
        using var store = new InMemoryCredentialStore();
        using var old = CredentialSource.Generate("example.com", new PasskeyUser([1], "one", "One"));
        using var next = CredentialSource.Generate("example.com", old.Info.User);
        await store.SaveAsync(old, [], TestContext.Current.CancellationToken);
        var error = await Assert.ThrowsAsync<PasskeyException>(() => store.SaveAsync(next, [old.Info.Id], TestContext.Current.CancellationToken).AsTask());
        Assert.Equal(PasskeyError.CredentialExcluded, error.Error);
        Assert.Equal(old.Info.Id, Assert.Single(await store.FindAsync("example.com", TestContext.Current.CancellationToken)).Id);
    }

    [Fact]
    public async Task ConcurrentSameUserCreationLeavesOneCompleteCredential()
    {
        using var store = new InMemoryCredentialStore();
        var tasks = Enumerable.Range(0, 12).Select(_ => Task.Run(async () =>
            await new SoftwareAuthenticator(store, new TestInteraction()).MakeCredentialAsync(Requests.Create(), TestContext.Current.CancellationToken), TestContext.Current.CancellationToken));
        var responses = await Task.WhenAll(tasks);
        var remaining = Assert.Single(await store.FindAsync("example.com", TestContext.Current.CancellationToken));
        Assert.Contains(responses, response => response.CredentialId == remaining.Id);
        var signed = await new SoftwareAuthenticator(store, new TestInteraction()).GetAssertionAsync(Requests.Get(), TestContext.Current.CancellationToken);
        Assert.Equal(remaining.Id, signed.CredentialId);
    }

    [Fact]
    public async Task CancellationWhileUncooperativeInteractionWaitsCannotCommitLater()
    {
        using var store = new InMemoryCredentialStore();
        using var cancellation = new CancellationTokenSource();
        var started = new TaskCompletionSource<UserInteractionRequest>(TaskCreationOptions.RunContinuationsAsynchronously);
        var completion = new TaskCompletionSource<UserInteractionResult>(TaskCreationOptions.RunContinuationsAsynchronously);
        var user = new CallbackUserInteraction((request, _) => { started.SetResult(request); return new(completion.Task); });
        var running = new SoftwareAuthenticator(store, user).MakeCredentialAsync(Requests.Create(), cancellation.Token);
        var request = await started.Task.WaitAsync(TimeSpan.FromSeconds(5), TestContext.Current.CancellationToken);
        await cancellation.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => running);
        completion.SetResult(new(request.OperationId, true, true, true));
        Assert.Empty(await store.FindAsync("example.com", TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task AuthorizationForAnotherOperationIsRejected()
    {
        using var store = new InMemoryCredentialStore();
        var user = new CallbackUserInteraction((_, _) => ValueTask.FromResult(new UserInteractionResult(Guid.NewGuid(), true, true, true)));
        var error = await Assert.ThrowsAsync<PasskeyException>(() => new SoftwareAuthenticator(store, user).MakeCredentialAsync(Requests.Create(), TestContext.Current.CancellationToken));
        Assert.Equal(PasskeyError.NotAllowed, error.Error);
        Assert.Empty(await store.FindAsync("example.com", TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task UnsupportedAlgorithmsFailBeforeUserInteraction()
    {
        using var store = new InMemoryCredentialStore();
        var user = new TestInteraction();
        var error = await Assert.ThrowsAsync<PasskeyException>(() => new SoftwareAuthenticator(store, user).MakeCredentialAsync(Requests.Create(algorithms: [-257, -8]), TestContext.Current.CancellationToken));
        Assert.Equal(PasskeyError.UnsupportedAlgorithm, error.Error);
        Assert.Empty(user.Requests);
        Assert.Empty(await store.FindAsync("example.com", TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task RequiredVerificationIsAlsoEnforcedForExistingCredentials()
    {
        using var store = new InMemoryCredentialStore();
        var user = new TestInteraction();
        var auth = new SoftwareAuthenticator(store, user);
        var created = await auth.MakeCredentialAsync(Requests.Create(), TestContext.Current.CancellationToken);
        var error = await Assert.ThrowsAsync<PasskeyException>(() => auth.GetAssertionAsync(
            Requests.Get(allow: [created.CredentialId], uv: UserVerificationRequirement.Required), TestContext.Current.CancellationToken));
        Assert.Equal(PasskeyError.NotAllowed, error.Error);
        Assert.Equal(created.CredentialId, Assert.Single(await store.FindAsync("example.com", TestContext.Current.CancellationToken)).Id);
    }

    [Fact]
    public async Task ForeignRpExclusionAndUnsupportedPreferredAlgorithmDoNotBlockEs256()
    {
        using var store = new InMemoryCredentialStore();
        var auth = new SoftwareAuthenticator(store, new TestInteraction());
        var foreign = await auth.MakeCredentialAsync(Requests.Create("other.com"), TestContext.Current.CancellationToken);
        var local = await auth.MakeCredentialAsync(Requests.Create(exclude: [foreign.CredentialId], algorithms: [-257, -7]), TestContext.Current.CancellationToken);
        Assert.Equal(local.CredentialId, Assert.Single(await store.FindAsync("example.com", TestContext.Current.CancellationToken)).Id);
    }

    [Fact]
    public async Task InputAndOutputBuffersCannotChangeAnAuthorizedOperation()
    {
        using var store = new InMemoryCredentialStore();
        var hash = new byte[32];
        var userHandle = new byte[] { 1 };
        var request = new MakeCredentialRequest("example.com", "Example", new PasskeyUser(userHandle, "One", "One"), hash, "https://example.com", [-7]);
        hash[0] = 9; userHandle[0] = 9; request.ClientDataHash[0] = 8; request.User.UserHandle[0] = 8;
        Assert.Equal(0, request.ClientDataHash[0]);
        Assert.Equal(1, request.User.UserHandle[0]);
        var auth = new SoftwareAuthenticator(store, new TestInteraction());
        var registration = await auth.MakeCredentialAsync(request, TestContext.Current.CancellationToken);
        var copy = registration.AttestationObject;
        copy[0] = 0;
        Assert.NotEqual(copy[0], registration.AttestationObject[0]);
        var result = await auth.GetAssertionAsync(Requests.Get(), TestContext.Current.CancellationToken);
        result.UserHandle[0] = 9;
        Assert.Equal(1, result.UserHandle[0]);
    }

    [Fact]
    public async Task DisposalAndPreCancelledSaveDoNotLeakOrChangeStore()
    {
        var store = new InMemoryCredentialStore();
        using var source = CredentialSource.Generate("example.com", new PasskeyUser([1], "One", "One"));
        using var cancellation = new CancellationTokenSource();
        await cancellation.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => store.SaveAsync(source, [], cancellation.Token).AsTask());
        Assert.Empty(await store.FindAsync("example.com", TestContext.Current.CancellationToken));
        await store.SaveAsync(source, [], TestContext.Current.CancellationToken);
        var ownedCopy = await store.ReadAsync("example.com", source.Info.Id, TestContext.Current.CancellationToken);
        Assert.NotNull(ownedCopy);
        ownedCopy.Dispose();
        Assert.Throws<ObjectDisposedException>(() => ownedCopy.Copy());
        using var independent = await store.ReadAsync("example.com", source.Info.Id, TestContext.Current.CancellationToken);
        Assert.NotNull(independent);
        store.Dispose();
        await Assert.ThrowsAsync<ObjectDisposedException>(() => store.FindAsync("example.com", TestContext.Current.CancellationToken).AsTask());
    }

    [Theory]
    [InlineData(UserVerificationRequirement.Discouraged)]
    [InlineData(UserVerificationRequirement.Preferred)]
    [InlineData(UserVerificationRequirement.Required)]
    public async Task InteractionReceivesTheCompleteVerificationPreference(UserVerificationRequirement preference)
    {
        using var store = new InMemoryCredentialStore();
        var user = new TestInteraction { Verified = true };
        var auth = new SoftwareAuthenticator(store, user);
        var created = await auth.MakeCredentialAsync(Requests.Create(uv: preference), TestContext.Current.CancellationToken);
        Assert.Equal(preference, user.Requests.Last().UserVerification);
        await auth.GetAssertionAsync(Requests.Get(allow: [created.CredentialId], uv: preference), TestContext.Current.CancellationToken);
        Assert.Equal(preference, user.Requests.Last().UserVerification);
        Assert.Equal(preference == UserVerificationRequirement.Required, user.Requests.Last().RequireUserVerification);
    }

    [Fact]
    public async Task ExclusionDisclosureRequiresPresenceWithoutUnnecessaryUv()
    {
        using var store = new InMemoryCredentialStore();
        var user = new TestInteraction { Verified = false };
        var auth = new SoftwareAuthenticator(store, user);
        var created = await auth.MakeCredentialAsync(Requests.Create(), TestContext.Current.CancellationToken);
        var error = await Assert.ThrowsAsync<PasskeyException>(() => auth.MakeCredentialAsync(
            Requests.Create(exclude: [created.CredentialId], uv: UserVerificationRequirement.Required), TestContext.Current.CancellationToken));
        Assert.Equal(PasskeyError.CredentialExcluded, error.Error);
        Assert.False(user.Requests.Last().RequireUserVerification);
        Assert.Equal(created.CredentialId, Assert.Single(await store.FindAsync("example.com", TestContext.Current.CancellationToken)).Id);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(65)]
    public void UserHandleHasProtocolLengthBounds(int length)
        => Assert.Throws<PasskeyException>(() => new PasskeyUser(new byte[length], "One", "One"));
}
