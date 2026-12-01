namespace PasskeySharp.Core.Tests;

public sealed class StoreBoundaryTests
{
    [Fact]
    public async Task AStoreReturningOtherRpMetadataCannotAuthorizeIt()
    {
        using var inner = new InMemoryCredentialStore();
        var other = await new SoftwareAuthenticator(inner, new TestInteraction()).MakeCredentialAsync(Requests.Create("other.com"), TestContext.Current.CancellationToken);
        var wrong = Assert.Single(await inner.FindAsync("other.com", TestContext.Current.CancellationToken));
        var adapter = new StoreAdapter(inner) { Metadata = [wrong] };
        var user = new TestInteraction();
        var error = await Assert.ThrowsAsync<PasskeyException>(() => new SoftwareAuthenticator(adapter, user)
            .GetAssertionAsync(Requests.Get(allow: [other.CredentialId]), TestContext.Current.CancellationToken));
        Assert.Equal(PasskeyError.NoCredentials, error.Error);
        Assert.Empty(user.Requests.Single().Candidates);
    }

    [Fact]
    public async Task SourceIsRecheckedAfterSelection()
    {
        using var inner = new InMemoryCredentialStore();
        var auth = new SoftwareAuthenticator(inner, new TestInteraction());
        var valid = await auth.MakeCredentialAsync(Requests.Create(), TestContext.Current.CancellationToken);
        var other = await auth.MakeCredentialAsync(Requests.Create("other.com"), TestContext.Current.CancellationToken);
        var adapter = new StoreAdapter(inner) { ReadRp = "other.com", ReadId = other.CredentialId };
        var error = await Assert.ThrowsAsync<PasskeyException>(() => new SoftwareAuthenticator(adapter, new TestInteraction())
            .GetAssertionAsync(Requests.Get(allow: [valid.CredentialId]), TestContext.Current.CancellationToken));
        Assert.Equal(PasskeyError.CredentialChanged, error.Error);
    }

    [Fact]
    public async Task ReplacementDuringPromptInvalidatesSelection()
    {
        using var store = new InMemoryCredentialStore();
        await new SoftwareAuthenticator(store, new TestInteraction()).MakeCredentialAsync(Requests.Create(), TestContext.Current.CancellationToken);
        var interaction = new CallbackUserInteraction(async (request, cancellationToken) =>
        {
            await new SoftwareAuthenticator(store, new TestInteraction()).MakeCredentialAsync(Requests.Create(), cancellationToken);
            return new(request.OperationId, true, true, false);
        });
        var error = await Assert.ThrowsAsync<PasskeyException>(() => new SoftwareAuthenticator(store, interaction).GetAssertionAsync(Requests.Get(), TestContext.Current.CancellationToken));
        Assert.Equal(PasskeyError.CredentialChanged, error.Error);
        Assert.Single(await store.FindAsync("example.com", TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task StorageFailureNeverReturnsARegistration()
    {
        using var inner = new InMemoryCredentialStore();
        var adapter = new StoreAdapter(inner) { FailSave = true };
        await Assert.ThrowsAsync<IOException>(() => new SoftwareAuthenticator(adapter, new TestInteraction()).MakeCredentialAsync(Requests.Create(), TestContext.Current.CancellationToken));
        Assert.Empty(await inner.FindAsync("example.com", TestContext.Current.CancellationToken));
    }

    private sealed class StoreAdapter(ICredentialStore inner) : ICredentialStore
    {
        public IReadOnlyList<CredentialInfo>? Metadata { get; init; }
        public string? ReadRp { get; init; }
        public string? ReadId { get; init; }
        public bool FailSave { get; init; }
        public ValueTask<IReadOnlyList<CredentialInfo>> FindAsync(string rpId, CancellationToken cancellationToken)
            => Metadata is null ? inner.FindAsync(rpId, cancellationToken) : ValueTask.FromResult(Metadata);
        public ValueTask<CredentialSource?> ReadAsync(string rpId, string credentialId, CancellationToken cancellationToken)
            => inner.ReadAsync(ReadRp ?? rpId, ReadId ?? credentialId, cancellationToken);
        public ValueTask SaveAsync(CredentialSource credential, IReadOnlyList<string> excludedCredentialIds, CancellationToken cancellationToken)
            => FailSave ? throw new IOException("Injected failure.") : inner.SaveAsync(credential, excludedCredentialIds, cancellationToken);
    }

    [Fact]
    public async Task CapacityFailureKeepsExistingCredentialsUsableAndAllowsReplacement()
    {
        using var store = new InMemoryCredentialStore();
        string? firstId = null;
        for (var i = 0; i < Validation.MaximumCredentialsPerRp; i++)
        {
            using var source = CredentialSource.Generate("example.com", new PasskeyUser(BitConverter.GetBytes(i), "user", "User"));
            firstId ??= source.Info.Id;
            await store.SaveAsync(source, [], TestContext.Current.CancellationToken);
        }
        using var extra = CredentialSource.Generate("example.com", new PasskeyUser(BitConverter.GetBytes(1024), "extra", "Extra"));
        await Assert.ThrowsAsync<PasskeyException>(() => store.SaveAsync(extra, [], TestContext.Current.CancellationToken).AsTask());
        var auth = new SoftwareAuthenticator(store, new TestInteraction());
        Assert.Equal(firstId, (await auth.GetAssertionAsync(Requests.Get(allow: [firstId!]), TestContext.Current.CancellationToken)).CredentialId);
        using var replacement = CredentialSource.Generate("example.com", new PasskeyUser(BitConverter.GetBytes(0), "new", "New"));
        await store.SaveAsync(replacement, [], TestContext.Current.CancellationToken);
        Assert.Equal(1024, (await store.FindAsync("example.com", TestContext.Current.CancellationToken)).Count);
        Assert.Null(await store.ReadAsync("example.com", firstId!, TestContext.Current.CancellationToken));
    }
}
