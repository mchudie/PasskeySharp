using System.Text.Json.Nodes;
using PasskeySharp.Core;
using PasskeySharp.WebAuthn;

namespace PasskeySharp.IntegrationTests;

public sealed class Phase4BoundaryTests
{
    private static CancellationToken Token => TestContext.Current.CancellationToken;
    [Fact]
    public async Task OptionalUnsupportedExtensionsHaveNoFabricatedOutput()
    {
        using var store = new InMemoryCredentialStore();
        var rp = new RelyingPartyFixture();
        var options = JsonNode.Parse(rp.CreationOptions().ToJson())!;
        options["extensions"] = new JsonObject
        {
            ["credProps"] = true, ["credentialProtectionPolicy"] = "userVerificationRequired", ["enforceCredentialProtectionPolicy"] = false,
            ["largeBlob"] = new JsonObject { ["support"] = "preferred" }, ["futureExtension"] = new JsonObject { ["x"] = 1 }
        };
        var client = new PasskeyClient(store, new FixedClientContextProvider("https://example.com"), new SimulatedUser(true));
        var response = await client.RegisterAsync(options.ToJsonString(), Token);
        Assert.True(response.ClientExtensionResults.GetProperty("credProps").GetProperty("rk").GetBoolean());
        Assert.Single(response.ClientExtensionResults.EnumerateObject());
    }

    [Theory]
    [InlineData("{\"credProps\":null}")]
    [InlineData("{\"credProps\":\"true\"}")]
    [InlineData("{\"credentialProtectionPolicy\":\"unknown\"}")]
    [InlineData("{\"enforceCredentialProtectionPolicy\":1}")]
    [InlineData("{\"largeBlob\":{\"support\":\"unknown\"}}")]
    public async Task KnownMalformedExtensionsRejectBeforeInteraction(string extensions)
    {
        using var store = new InMemoryCredentialStore(); var user = new SimulatedUser(true);
        var options = JsonNode.Parse(new RelyingPartyFixture().CreationOptions().ToJson())!;
        options["extensions"] = JsonNode.Parse(extensions);
        var client = new PasskeyClient(store, new FixedClientContextProvider("https://example.com"), user);
        var error = await Assert.ThrowsAsync<PasskeyException>(() => client.RegisterAsync(options.ToJsonString(), Token));
        Assert.Equal(PasskeyError.InvalidRequest, error.Error); Assert.Equal(0, user.Calls);
    }

    [Fact]
    public async Task ConfirmationAdapterEscapesControlAndBidiText()
    {
        using var store = new InMemoryCredentialStore(); using var input = new StringReader("yes\n"); using var output = new StringWriter();
        var options = JsonNode.Parse(new RelyingPartyFixture().CreationOptions().ToJson())!;
        options["user"]!["name"] = "alice\u202Eadmin\u001B[2J";
        var client = new PasskeyClient(store, new FixedClientContextProvider("https://example.com"),
            new PasskeySharp.SdkExample.ConsoleConsent(input, output));
        await client.RegisterAsync(options.ToJsonString(), Token);
        Assert.DoesNotContain('\u202E', output.ToString()); Assert.DoesNotContain('\u001B', output.ToString());
        Assert.Contains("\\u202E", output.ToString()); Assert.Contains("example.com", output.ToString());
    }
}
