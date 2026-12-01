using PasskeySharp.Core;
using PasskeySharp.SdkExample;
using PasskeySharp.WebAuthn;

namespace PasskeySharp.IntegrationTests;

public sealed class ExampleInteractionTests
{
    private static CancellationToken Token => TestContext.Current.CancellationToken;

    [Fact]
    public async Task ExampleHostExplicitConsentWorksWithoutClaimingUv()
    {
        // Simulated input for the example adapter; not evidence of real user presence.
        using var input = new StringReader("yes\nyes\n");
        using var output = new StringWriter();
        using var store = new InMemoryCredentialStore();
        var client = new PasskeyClient(store, new FixedClientContextProvider("https://login.example.com"), new ConsoleConsent(input, output));
        var rp = new RelyingPartyFixture();
        var options = rp.CreationOptions();
        var registered = await rp.VerifyRegistration(options, (await client.RegisterAsync(options.ToJson(), Token)).ToJson());
        var get = rp.AssertionOptions(registered.Id);
        await rp.VerifyAssertion(get, (await client.AuthenticateAsync(get.ToJson(), Token)).ToJson(), registered);
        Assert.Contains("Type yes", output.ToString());
    }

    [Fact]
    public async Task ExampleHostRejectsNoConsentAndRequiredUv()
    {
        using var store = new InMemoryCredentialStore();
        using var output = new StringWriter();
        using var deniedInput = new StringReader("no\n");
        var client = new PasskeyClient(store, new FixedClientContextProvider("https://example.com"), new ConsoleConsent(deniedInput, output));
        var error = await Assert.ThrowsAsync<PasskeyException>(() => client.RegisterAsync(ClientPolicyTests.Creation().ToJsonString(), Token));
        Assert.Equal(PasskeyError.NotAllowed, error.Error);
        var options = ClientPolicyTests.Creation();
        options["authenticatorSelection"] = new System.Text.Json.Nodes.JsonObject { ["userVerification"] = "required" };
        using var yesInput = new StringReader("yes\n");
        var withoutVerifier = new PasskeyClient(store, new FixedClientContextProvider("https://example.com"), new ConsoleConsent(yesInput, output));
        await Assert.ThrowsAsync<PasskeyException>(() => withoutVerifier.RegisterAsync(options.ToJsonString(), Token));
        Assert.Empty(await store.FindAsync("example.com", Token));
    }
}
