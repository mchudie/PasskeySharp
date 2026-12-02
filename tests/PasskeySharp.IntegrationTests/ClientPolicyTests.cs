using System.Buffers.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using PasskeySharp.Core;
using PasskeySharp.WebAuthn;

namespace PasskeySharp.IntegrationTests;

public sealed class ClientPolicyTests
{
    private static CancellationToken Token => TestContext.Current.CancellationToken;

    internal static JsonObject Creation(string? rpId = "example.com")
    {
        var rp = new JsonObject { ["name"] = "Example" };
        if (rpId is not null) rp["id"] = rpId; // Omitted and explicitly null are different JSON inputs.
        return new JsonObject
        {
        ["rp"] = rp,
        ["user"] = new JsonObject { ["id"] = "AQ", ["name"] = "one", ["displayName"] = "One" },
        ["challenge"] = Base64Url.EncodeToString(new byte[32]),
        ["pubKeyCredParams"] = new JsonArray(new JsonObject { ["type"] = "public-key", ["alg"] = -7 })
        };
    }

    [Theory]
    [InlineData("https://login.example.com", "example.com", "https://login.example.com")]
    [InlineData("https://EXAMPLE.COM:443/", "example.com", "https://example.com")]
    [InlineData("https://login.example.com:8443", "example.com", "https://login.example.com:8443")]
    [InlineData("https://example.co.uk", "example.co.uk", "https://example.co.uk")]
    [InlineData("https://tenant.github.io", "tenant.github.io", "https://tenant.github.io")]
    [InlineData("https://www.city.kawasaki.jp", "city.kawasaki.jp", "https://www.city.kawasaki.jp")]
    [InlineData("https://www.ck", "www.ck", "https://www.ck")]
    [InlineData("https://bücher.de", "bücher.de", "https://xn--bcher-kva.de")]
    [InlineData("https://login.example.com", null, "https://login.example.com")]
    public async Task OriginPolicyAcceptsKnownBoundariesAndPreservesOrigin(string origin, string? rpId, string expectedOrigin)
    {
        using var store = new InMemoryCredentialStore();
        var user = new SimulatedUser();
        var client = new PasskeyClient(store, new FixedClientContextProvider(origin), user);
        var response = await client.RegisterAsync(Creation(rpId).ToJsonString(), Token);
        using var data = JsonDocument.Parse(Base64Url.DecodeFromChars(response.Response.ClientDataJson));
        Assert.Equal(expectedOrigin, data.RootElement.GetProperty("origin").GetString());
        Assert.Equal(1, user.Calls);
        Assert.Equal(rpId is null ? "login.example.com" : rpId == "bücher.de" ? "xn--bcher-kva.de" : rpId, user.LastRequest!.RpId);
    }

    [Theory]
    [InlineData("http://example.com", "example.com")]
    [InlineData("http://localhost", "localhost")]
    [InlineData("https://evil-example.com", "example.com")]
    [InlineData("https://example.com.evil.com", "example.com")]
    [InlineData("https://example.com", "com")]
    [InlineData("https://example.co.uk", "co.uk")]
    [InlineData("https://tenant.github.io", "github.io")]
    [InlineData("https://one.s3.amazonaws.com", "s3.amazonaws.com")]
    [InlineData("https://www.foo.kawasaki.jp", "foo.kawasaki.jp")]
    [InlineData("https://a.b.ck", "b.ck")]
    [InlineData("https://www.example.com.", "example.com")]
    [InlineData("https://example.com", "example.com.")]
    [InlineData("https://example.com", "https://example.com")]
    [InlineData("https://example.com", "example.com:443")]
    [InlineData("https://example.com", "example.com/")]
    [InlineData("https://example.com", "other.com")]
    [InlineData("https://name@example.com", "example.com")]
    [InlineData("https://example.com/path", "example.com")]
    [InlineData("https://example.com?x=1", "example.com")]
    [InlineData("https://example.com#fragment", "example.com")]
    [InlineData("https://example.com\\@evil.com", "example.com")]
    [InlineData("https://127.0.0.1", "127.0.0.1")]
    [InlineData("https://[::1]", "localhost")]
    [InlineData("https://example.unknown-tld-invalid", "example.unknown-tld-invalid")]
    [InlineData("null", "example.com")]
    public async Task InvalidOriginsFailBeforeInteractionOrCredentialCreation(string origin, string rpId)
    {
        using var store = new InMemoryCredentialStore();
        var user = new SimulatedUser();
        var client = new PasskeyClient(store, new FixedClientContextProvider(origin), user);
        var error = await Assert.ThrowsAsync<PasskeyException>(() => client.RegisterAsync(Creation(rpId).ToJsonString(), Token));
        Assert.Equal(PasskeyError.InvalidOrigin, error.Error);
        Assert.Equal(0, user.Calls);
        Assert.Empty(await store.FindAsync("example.com", Token));
    }

    [Fact]
    public async Task HttpLocalhostRequiresExplicitHostPolicy()
    {
        using var store = new InMemoryCredentialStore();
        var client = new PasskeyClient(store, new FixedClientContextProvider("http://localhost:5000"), new SimulatedUser(),
            new PasskeyClientOptions { AllowHttpLocalhost = true });
        var response = await client.RegisterAsync(Creation("localhost").ToJsonString(), Token);
        using var data = JsonDocument.Parse(Base64Url.DecodeFromChars(response.Response.ClientDataJson));
        Assert.Equal("http://localhost:5000", data.RootElement.GetProperty("origin").GetString());
    }

    [Fact]
    public async Task OptionsCannotSupplyTheirOwnTrustedOrigin()
    {
        using var store = new InMemoryCredentialStore();
        var client = new PasskeyClient(store, new FixedClientContextProvider("https://evil.net"), new SimulatedUser());
        var json = Creation();
        json["origin"] = "https://example.com";
        var error = await Assert.ThrowsAsync<PasskeyException>(() => client.RegisterAsync(json.ToJsonString(), Token));
        Assert.Equal(PasskeyError.InvalidOrigin, error.Error);
    }

    [Fact]
    public async Task CrossOriginContextIsExplicitlyUnsupported()
    {
        using var store = new InMemoryCredentialStore();
        var client = new PasskeyClient(store, new ContextProvider(new ClientContext("https://example.com", true, "https://top.com")), new SimulatedUser());
        var error = await Assert.ThrowsAsync<PasskeyException>(() => client.RegisterAsync(Creation().ToJsonString(), Token));
        Assert.Equal(PasskeyError.UnsupportedFeature, error.Error);
    }

    [Theory]
    [InlineData("attestation")]
    [InlineData("attachment")]
    [InlineData("credProtect")]
    [InlineData("enforce")]
    [InlineData("largeBlob")]
    [InlineData("appid")]
    [InlineData("mediation")]
    public async Task UnsupportedSecurityRequirementsAreNotSilentlyDowngraded(string setting)
    {
        using var store = new InMemoryCredentialStore();
        var json = Creation();
        switch (setting)
        {
            case "attestation": json["attestation"] = "enterprise"; break;
            case "attachment": json["authenticatorSelection"] = new JsonObject { ["authenticatorAttachment"] = "cross-platform" }; break;
            case "credProtect": json["extensions"] = new JsonObject { ["credentialProtectionPolicy"] = "userVerificationRequired", ["enforceCredentialProtectionPolicy"] = true }; break;
            case "enforce": json["extensions"] = new JsonObject { ["enforceCredentialProtectionPolicy"] = true }; break;
            case "largeBlob": json["extensions"] = new JsonObject { ["largeBlob"] = new JsonObject { ["support"] = "required" } }; break;
            case "appid": json["extensions"] = new JsonObject { ["appidExclude"] = "https://example.com/appid" }; break;
            case "mediation": json = new JsonObject { ["publicKey"] = json, ["mediation"] = "conditional" }; break;
        }
        var user = new SimulatedUser();
        var client = new PasskeyClient(store, new FixedClientContextProvider("https://example.com"), user);
        var error = await Assert.ThrowsAsync<PasskeyException>(() => client.RegisterAsync(json.ToJsonString(), Token));
        Assert.Equal(PasskeyError.UnsupportedFeature, error.Error);
        Assert.Equal(0, user.Calls);
    }

    [Fact]
    public async Task TimeoutBoundsContextAndUncooperativeInteraction()
    {
        using var store = new InMemoryCredentialStore();
        var pending = new TaskCompletionSource<UserInteractionResult>(TaskCreationOptions.RunContinuationsAsynchronously);
        var captured = new TaskCompletionSource<UserInteractionRequest>(TaskCreationOptions.RunContinuationsAsynchronously);
        var interaction = new CallbackUserInteraction((request, _) => { captured.SetResult(request); return new(pending.Task); });
        var client = new PasskeyClient(store, new FixedClientContextProvider("https://example.com"), interaction,
            new PasskeyClientOptions { MaximumOperationTime = TimeSpan.FromMilliseconds(500) });
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => client.RegisterAsync(Creation().ToJsonString(), Token));
        var request = await captured.Task.WaitAsync(TimeSpan.FromSeconds(5), Token);
        pending.SetResult(new(request.OperationId, true, true, true));
        Assert.Empty(await store.FindAsync("example.com", Token));

        var slowContext = new PendingContextProvider();
        var second = new PasskeyClient(store, slowContext, new SimulatedUser(),
            new PasskeyClientOptions { MaximumOperationTime = TimeSpan.FromMilliseconds(30) });
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => second.RegisterAsync(Creation().ToJsonString(), Token));
        slowContext.Pending.SetResult(new ClientContext("https://example.com"));
        Assert.Empty(await store.FindAsync("example.com", Token));
    }

    [Fact]
    public async Task CancelledSdkCallDoesNotConsultTheProvider()
    {
        using var store = new InMemoryCredentialStore();
        using var cancelled = new CancellationTokenSource();
        await cancelled.CancelAsync();
        var context = new PendingContextProvider();
        var client = new PasskeyClient(store, context, new SimulatedUser());
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => client.RegisterAsync(Creation().ToJsonString(), cancelled.Token));
        Assert.Equal(0, context.Calls);
    }

    private sealed class ContextProvider(ClientContext context) : IClientContextProvider
    {
        public ValueTask<ClientContext> GetContextAsync(CancellationToken cancellationToken) => ValueTask.FromResult(context);
    }

    private sealed class PendingContextProvider : IClientContextProvider
    {
        public TaskCompletionSource<ClientContext> Pending { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public int Calls { get; private set; }
        public ValueTask<ClientContext> GetContextAsync(CancellationToken cancellationToken) { Calls++; return new(Pending.Task); }
    }
}
