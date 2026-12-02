using System.Text.Json.Nodes;
using PasskeySharp.Core;
using PasskeySharp.WebAuthn;

namespace PasskeySharp.IntegrationTests;

public sealed class AttestationPolicyTests
{
    private static CancellationToken Token => TestContext.Current.CancellationToken;

    [Theory]
    [InlineData("\"indirect\"", PasskeyError.UnsupportedFeature)]
    [InlineData("\"enterprise\"", PasskeyError.UnsupportedFeature)]
    [InlineData("\"unknown\"", PasskeyError.UnsupportedFeature)]
    [InlineData("\"\"", PasskeyError.UnsupportedFeature)]
    [InlineData("\"Direct\"", PasskeyError.UnsupportedFeature)]
    [InlineData("\"NONE\"", PasskeyError.UnsupportedFeature)]
    [InlineData("null", PasskeyError.InvalidRequest)]
    [InlineData("true", PasskeyError.InvalidRequest)]
    [InlineData("42", PasskeyError.InvalidRequest)]
    [InlineData("{}", PasskeyError.InvalidRequest)]
    [InlineData("[]", PasskeyError.InvalidRequest)]
    public async Task OtherAttestationValuesStillFailBeforeInteractionOrStorage(string value, PasskeyError expected)
    {
        using var store = new InMemoryCredentialStore();
        var options = ClientPolicyTests.Creation();
        options["attestation"] = JsonNode.Parse(value);
        var user = new SimulatedUser();
        var client = new PasskeyClient(store, new FixedClientContextProvider("https://example.com"), user);

        var error = await Assert.ThrowsAsync<PasskeyException>(() => client.RegisterAsync(options.ToJsonString(), Token));

        Assert.Equal(expected, error.Error);
        Assert.Equal(0, user.Calls);
        Assert.Empty(await store.FindAsync("example.com", Token));
    }

    [Theory]
    [InlineData(false, true, true)]
    [InlineData(true, false, true)]
    [InlineData(true, true, false)]
    public async Task DirectStillRequiresConsentPresenceAndRequiredVerification(bool consent, bool presence, bool verified)
    {
        using var store = new InMemoryCredentialStore();
        var options = DirectOptions();
        options["authenticatorSelection"] = new JsonObject { ["userVerification"] = "required" };
        var calls = 0;
        var user = new CallbackUserInteraction((request, _) =>
        {
            calls++;
            Assert.Equal(UserVerificationRequirement.Required, request.UserVerification);
            return ValueTask.FromResult(new UserInteractionResult(request.OperationId, consent, presence, verified));
        });
        var client = new PasskeyClient(store, new FixedClientContextProvider("https://example.com"), user);

        var error = await Assert.ThrowsAsync<PasskeyException>(() => client.RegisterAsync(options.ToJsonString(), Token));

        Assert.Equal(PasskeyError.NotAllowed, error.Error);
        Assert.Equal(1, calls);
        Assert.Empty(await store.FindAsync("example.com", Token));
    }

    [Fact]
    public async Task DirectWithoutInteractionStillDefaultsToDenial()
    {
        using var store = new InMemoryCredentialStore();
        var client = new PasskeyClient(store, new FixedClientContextProvider("https://example.com"));

        var error = await Assert.ThrowsAsync<PasskeyException>(() => client.RegisterAsync(DirectOptions().ToJsonString(), Token));

        Assert.Equal(PasskeyError.NotAllowed, error.Error);
        Assert.Empty(await store.FindAsync("example.com", Token));
    }

    [Fact]
    public async Task DirectStillRejectsUnrelatedOriginBeforeInteraction()
    {
        using var store = new InMemoryCredentialStore();
        var user = new SimulatedUser();
        var client = new PasskeyClient(store, new FixedClientContextProvider("https://evil.example.net"), user);

        var error = await Assert.ThrowsAsync<PasskeyException>(() => client.RegisterAsync(DirectOptions().ToJsonString(), Token));

        Assert.Equal(PasskeyError.InvalidOrigin, error.Error);
        Assert.Equal(0, user.Calls);
        Assert.Empty(await store.FindAsync("example.com", Token));
    }

    [Fact]
    public async Task DirectStillHonorsExcludedCredentialsAfterConsent()
    {
        using var store = new InMemoryCredentialStore();
        var user = new SimulatedUser();
        var client = new PasskeyClient(store, new FixedClientContextProvider("https://example.com"), user);
        var options = DirectOptions();
        var registered = await client.RegisterAsync(options.ToJsonString(), Token);
        options["excludeCredentials"] = new JsonArray(new JsonObject { ["type"] = "public-key", ["id"] = registered.Id });

        var error = await Assert.ThrowsAsync<PasskeyException>(() => client.RegisterAsync(options.ToJsonString(), Token));

        Assert.Equal(PasskeyError.CredentialExcluded, error.Error);
        Assert.Equal(2, user.Calls);
        Assert.Equal(CeremonyKind.ExcludedCredential, user.LastRequest!.Kind);
        Assert.Equal(registered.Id, Assert.Single(await store.FindAsync("example.com", Token)).Id);
    }

    private static JsonObject DirectOptions()
    {
        var options = ClientPolicyTests.Creation();
        options["attestation"] = "direct";
        return options;
    }
}
