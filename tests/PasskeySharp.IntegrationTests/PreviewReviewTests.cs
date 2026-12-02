using System.Buffers.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using PasskeySharp.Core;
using PasskeySharp.WebAuthn;

namespace PasskeySharp.IntegrationTests;

public sealed class PreviewReviewTests
{
    private static CancellationToken Token => TestContext.Current.CancellationToken;

    [Fact]
    public async Task RegistrationContainsTheLevel3JsonMembers()
    {
        using var store = new InMemoryCredentialStore();
        var client = new PasskeyClient(store, new FixedClientContextProvider("https://login.example.com"), new SimulatedUser());
        var rp = new RelyingPartyFixture();
        var requestJson = JsonNode.Parse(rp.CreationOptions().ToJson())!;
        requestJson["pubKeyCredParams"] = new JsonArray(new JsonObject { ["type"] = "public-key", ["alg"] = -7 });
        var options = JsonSerializer.Deserialize<Fido2NetLib.CredentialCreateOptions>(requestJson.ToJsonString())!;
        var registration = await client.RegisterAsync(options.ToJson(), Token);
        await rp.VerifyRegistration(options, registration.ToJson());
        using var json = JsonDocument.Parse(registration.ToJson());
        var response = json.RootElement.GetProperty("response");
        Assert.True(response.TryGetProperty("authenticatorData", out var authData));
        Assert.True(response.TryGetProperty("publicKeyAlgorithm", out var algorithm));
        Assert.True(response.TryGetProperty("publicKey", out var publicKey));
        Assert.Equal(-7, algorithm.GetInt32());
        Assert.NotEmpty(Base64Url.DecodeFromChars(authData.GetString()!));
        using var verifier = System.Security.Cryptography.ECDsa.Create();
        var spki = Base64Url.DecodeFromChars(publicKey.GetString()!);
        verifier.ImportSubjectPublicKeyInfo(spki, out var read);
        Assert.Equal(spki.Length, read);
        var request = rp.AssertionOptions();
        var assertion = await client.AuthenticateAsync(request.ToJson(), Token);
        var signed = Base64Url.DecodeFromChars(assertion.Response.AuthenticatorData)
            .Concat(System.Security.Cryptography.SHA256.HashData(Base64Url.DecodeFromChars(assertion.Response.ClientDataJson))).ToArray();
        Assert.True(verifier.VerifyData(signed, Base64Url.DecodeFromChars(assertion.Response.Signature),
            System.Security.Cryptography.HashAlgorithmName.SHA256, System.Security.Cryptography.DSASignatureFormat.Rfc3279DerSequence));
    }

    [Theory]
    [InlineData("allowCredentials")]
    [InlineData("userVerification")]
    [InlineData("rpId")]
    public async Task ExplicitNullCannotBroadenAnAuthenticationRequest(string member)
    {
        using var store = new InMemoryCredentialStore();
        var user = new SimulatedUser();
        var client = new PasskeyClient(store, new FixedClientContextProvider("https://example.com"), user);
        await client.RegisterAsync(ClientPolicyTests.Creation().ToJsonString(), Token);
        var before = user.Calls;
        var options = new JsonObject
        {
            ["rpId"] = "example.com",
            ["challenge"] = Base64Url.EncodeToString(new byte[32]),
            [member] = null
        };
        var error = await Assert.ThrowsAsync<PasskeyException>(() => client.AuthenticateAsync(options.ToJsonString(), Token));
        Assert.Equal(PasskeyError.InvalidRequest, error.Error);
        Assert.Equal(before, user.Calls);
    }

    [Theory]
    [InlineData("pubKeyCredParams")]
    [InlineData("excludeCredentials")]
    [InlineData("authenticatorSelection")]
    public async Task ExplicitNullCannotBroadenRegistrationOptions(string member)
    {
        using var store = new InMemoryCredentialStore();
        var user = new SimulatedUser();
        var client = new PasskeyClient(store, new FixedClientContextProvider("https://example.com"), user);
        var options = ClientPolicyTests.Creation();
        options[member] = null;
        var error = await Assert.ThrowsAsync<PasskeyException>(() => client.RegisterAsync(options.ToJsonString(), Token));
        Assert.Equal(PasskeyError.InvalidRequest, error.Error);
        Assert.Equal(0, user.Calls);
    }

    [Theory]
    [InlineData("https://example.com/.")]
    [InlineData("https://example.com/a/..")]
    [InlineData("https://@example.com")]
    [InlineData("https://example.com?")]
    [InlineData("https://example.com#")]
    public async Task OriginValidationExaminesTheOriginalAuthority(string origin)
    {
        using var store = new InMemoryCredentialStore();
        var user = new SimulatedUser();
        var client = new PasskeyClient(store, new FixedClientContextProvider(origin), user);
        var error = await Assert.ThrowsAsync<PasskeyException>(() => client.RegisterAsync(ClientPolicyTests.Creation().ToJsonString(), Token));
        Assert.Equal(PasskeyError.InvalidOrigin, error.Error);
        Assert.Equal(0, user.Calls);
    }


    [Theory]
    [InlineData("hints")]
    [InlineData("attestationFormats")]
    public async Task KnownAdvisoryMembersStillRequireTheirDeclaredShape(string member)
    {
        using var store = new InMemoryCredentialStore();
        var user = new SimulatedUser();
        var client = new PasskeyClient(store, new FixedClientContextProvider("https://example.com"), user);
        var options = ClientPolicyTests.Creation();
        options[member] = new JsonArray(42);
        var error = await Assert.ThrowsAsync<PasskeyException>(() => client.RegisterAsync(options.ToJsonString(), Token));
        Assert.Equal(PasskeyError.InvalidRequest, error.Error);
        Assert.Equal(0, user.Calls);
    }

    [Fact]
    public async Task NullNestedRequirementAndMalformedTransportHintsAreRejected()
    {
        using var store = new InMemoryCredentialStore();
        var client = new PasskeyClient(store, new FixedClientContextProvider("https://example.com"), new SimulatedUser());
        var options = ClientPolicyTests.Creation();
        options["authenticatorSelection"] = new JsonObject { ["userVerification"] = null };
        await Assert.ThrowsAsync<PasskeyException>(() => client.RegisterAsync(options.ToJsonString(), Token));
        options.Remove("authenticatorSelection");
        options["excludeCredentials"] = new JsonArray(new JsonObject { ["type"] = "public-key", ["id"] = "AQ", ["transports"] = "usb" });
        await Assert.ThrowsAsync<PasskeyException>(() => client.RegisterAsync(options.ToJsonString(), Token));
    }

    [Fact]
    public async Task RawUnpairedUtf16IsRejectedRatherThanReplaced()
    {
        using var store = new InMemoryCredentialStore();
        var client = new PasskeyClient(store, new FixedClientContextProvider("https://example.com"), new SimulatedUser());
        var json = ClientPolicyTests.Creation().ToJsonString().Replace("\"One\"", "\"" + '\uD800' + "\"");
        var error = await Assert.ThrowsAsync<PasskeyException>(() => client.RegisterAsync(json, Token));
        Assert.Equal(PasskeyError.InvalidRequest, error.Error);
    }
}
