using System.Buffers.Text;
using System.Text.Json.Nodes;
using PasskeySharp.Core;
using PasskeySharp.WebAuthn;

namespace PasskeySharp.IntegrationTests;

public sealed class InputValidationTests
{
    private static CancellationToken Token => TestContext.Current.CancellationToken;

    [Theory]
    [InlineData("emptyUser")]
    [InlineData("longUser")]
    [InlineData("base64Padding")]
    [InlineData("base64Alphabet")]
    [InlineData("base64TrailingBits")]
    [InlineData("emptyChallenge")]
    [InlineData("longChallenge")]
    [InlineData("stringAlgorithm")]
    [InlineData("largeAlgorithm")]
    [InlineData("wrongAlgorithmList")]
    [InlineData("manyAlgorithms")]
    [InlineData("unknownUv")]
    [InlineData("wrongResident")]
    [InlineData("invalidBoolean")]
    [InlineData("negativeTimeout")]
    [InlineData("stringTimeout")]
    [InlineData("wrongExtensions")]
    [InlineData("wrongExcludeType")]
    [InlineData("longCredentialId")]
    [InlineData("manyCredentials")]
    [InlineData("largeDisplayName")]
    public async Task MalformedOptionsFailBeforeInteractionAndStoreChanges(string scenario)
    {
        using var store = new InMemoryCredentialStore();
        var json = ClientPolicyTests.Creation();
        switch (scenario)
        {
            case "emptyUser": json["user"]!["id"] = ""; break;
            case "longUser": json["user"]!["id"] = Base64Url.EncodeToString(new byte[65]); break;
            case "base64Padding": json["user"]!["id"] = "AQ=="; break;
            case "base64Alphabet": json["user"]!["id"] = "+/8"; break;
            case "base64TrailingBits": json["user"]!["id"] = "AR"; break;
            case "emptyChallenge": json["challenge"] = ""; break;
            case "longChallenge": json["challenge"] = Base64Url.EncodeToString(new byte[1025]); break;
            case "stringAlgorithm": json["pubKeyCredParams"]![0]!["alg"] = "-7"; break;
            case "largeAlgorithm": json["pubKeyCredParams"]![0]!["alg"] = long.MaxValue; break;
            case "wrongAlgorithmList": json["pubKeyCredParams"] = new JsonObject(); break;
            case "manyAlgorithms": json["pubKeyCredParams"] = new JsonArray(Enumerable.Range(0, 65).Select(_ => (JsonNode)new JsonObject { ["type"] = "public-key", ["alg"] = -7 }).ToArray()); break;
            case "unknownUv": json["authenticatorSelection"] = new JsonObject { ["userVerification"] = "maybe" }; break;
            case "wrongResident": json["authenticatorSelection"] = new JsonObject { ["residentKey"] = "never" }; break;
            case "invalidBoolean": json["authenticatorSelection"] = new JsonObject { ["requireResidentKey"] = "true" }; break;
            case "negativeTimeout": json["timeout"] = -1; break;
            case "stringTimeout": json["timeout"] = "100"; break;
            case "wrongExtensions": json["extensions"] = new JsonArray(); break;
            case "wrongExcludeType": json["excludeCredentials"] = new JsonArray(new JsonObject { ["type"] = "other", ["id"] = "AQ" }); break;
            case "longCredentialId": json["excludeCredentials"] = new JsonArray(new JsonObject { ["type"] = "public-key", ["id"] = Base64Url.EncodeToString(new byte[1024]) }); break;
            case "manyCredentials": json["excludeCredentials"] = new JsonArray(Enumerable.Range(0, 65).Select(_ => (JsonNode)new JsonObject { ["type"] = "public-key", ["id"] = "AQ" }).ToArray()); break;
            case "largeDisplayName": json["user"]!["displayName"] = new string('x', 1025); break;
        }
        var user = new SimulatedUser();
        var client = new PasskeyClient(store, new FixedClientContextProvider("https://example.com"), user);
        var error = await Assert.ThrowsAsync<PasskeyException>(() => client.RegisterAsync(json.ToJsonString(), Token));
        Assert.Equal(PasskeyError.InvalidRequest, error.Error);
        Assert.Equal(0, user.Calls);
        Assert.Empty(await store.FindAsync("example.com", Token));
    }

    [Theory]
    [InlineData("{")]
    [InlineData("[]")]
    [InlineData("{\"rp\":{},\"rp\":{}}")]
    [InlineData("{\"rp\":{},\"\\u0072p\":{}}")]
    [InlineData("{\"publicKey\":\"bad\"}")]
    [InlineData("{\"extensions\":{\"x\":1,\"x\":2}}")]
    [InlineData("{\"extensions\":{\"unknown\":\"\\uD800\"}}")]
    public async Task MalformedOrDuplicateJsonIsRejected(string json)
    {
        using var store = new InMemoryCredentialStore();
        var client = new PasskeyClient(store, new FixedClientContextProvider("https://example.com"), new SimulatedUser());
        var error = await Assert.ThrowsAsync<PasskeyException>(() => client.RegisterAsync(json, Token));
        Assert.Equal(PasskeyError.InvalidRequest, error.Error);
    }

    [Fact]
    public async Task JsonSizeAndDepthAreBounded()
    {
        using var store = new InMemoryCredentialStore();
        var client = new PasskeyClient(store, new FixedClientContextProvider("https://example.com"), new SimulatedUser());
        var large = ClientPolicyTests.Creation();
        large["unknown"] = new string('x', 65_536);
        await Assert.ThrowsAsync<PasskeyException>(() => client.RegisterAsync(large.ToJsonString(), Token));
        var deep = "{\"x\":" + new string('[', 20) + "0" + new string(']', 20) + "}";
        await Assert.ThrowsAsync<PasskeyException>(() => client.RegisterAsync(deep, Token));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task EmptyOrOmittedAlgorithmListUsesL3DefaultEs256(bool omit)
    {
        using var store = new InMemoryCredentialStore();
        var json = ClientPolicyTests.Creation();
        if (omit) json.Remove("pubKeyCredParams"); else json["pubKeyCredParams"] = new JsonArray();
        var response = await new PasskeyClient(store, new FixedClientContextProvider("https://example.com"), new SimulatedUser())
            .RegisterAsync(json.ToJsonString(), Token);
        Assert.NotEmpty(response.Id);
    }

    [Fact]
    public async Task ExplicitUnsupportedAlgorithmsNeverFallBackToEs256()
    {
        using var store = new InMemoryCredentialStore();
        var json = ClientPolicyTests.Creation();
        json["pubKeyCredParams"]![0]!["alg"] = -999;
        var client = new PasskeyClient(store, new FixedClientContextProvider("https://example.com"), new SimulatedUser());
        var error = await Assert.ThrowsAsync<PasskeyException>(() => client.RegisterAsync(json.ToJsonString(), Token));
        Assert.Equal(PasskeyError.UnsupportedAlgorithm, error.Error);
        Assert.Empty(await store.FindAsync("example.com", Token));
    }

    [Fact]
    public async Task SuppliedFlagsCannotForgeUvOrCounterAndUnknownExtensionsProduceNoResult()
    {
        using var store = new InMemoryCredentialStore();
        var client = new PasskeyClient(store, new FixedClientContextProvider("https://example.com"), new SimulatedUser(false));
        var registration = await client.RegisterAsync(ClientPolicyTests.Creation().ToJsonString(), Token);
        var get = new JsonObject
        {
            ["rpId"] = "example.com",
            ["challenge"] = Base64Url.EncodeToString(new byte[32]),
            ["flags"] = 255, ["userVerified"] = true, ["signCount"] = 1000,
            ["extensions"] = new JsonObject { ["futureOptionalExtension"] = true }
        };
        var assertion = await client.AuthenticateAsync(get.ToJsonString(), Token);
        var authData = Base64Url.DecodeFromChars(assertion.Response.AuthenticatorData);
        Assert.Equal(0x09, authData[32]);
        Assert.Equal(new byte[4], authData[33..37]);
        Assert.Equal("{}", assertion.ClientExtensionResults.GetRawText());
        Assert.Equal(registration.Id, assertion.Id);
    }

    [Fact]
    public async Task AuthenticationUsesSameStrictParserAndRejectsMissingChallenge()
    {
        using var store = new InMemoryCredentialStore();
        var client = new PasskeyClient(store, new FixedClientContextProvider("https://example.com"), new SimulatedUser());
        var error = await Assert.ThrowsAsync<PasskeyException>(() => client.AuthenticateAsync("{\"rpId\":\"example.com\"}", Token));
        Assert.Equal(PasskeyError.InvalidRequest, error.Error);
    }
}
