using System.Buffers.Text;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Fido2NetLib;
using Fido2NetLib.Objects;
using PasskeySharp.Core;
using PasskeySharp.WebAuthn;
using RpVerification = Fido2NetLib.Objects.UserVerificationRequirement;

namespace PasskeySharp.IntegrationTests;

public sealed class WebAuthnCompatibilityTests
{
    private static CancellationToken Token => TestContext.Current.CancellationToken;

    [Theory]
    [InlineData(false, AttestationConveyancePreference.None)]
    [InlineData(true, AttestationConveyancePreference.None)]
    [InlineData(false, AttestationConveyancePreference.Direct)]
    [InlineData(true, AttestationConveyancePreference.Direct)]
    public async Task StandardServerOptionsProduceAcceptedRegistrationAndAuthentication(bool verified,
        AttestationConveyancePreference attestation)
    {
        using var store = new InMemoryCredentialStore();
        var rp = new RelyingPartyFixture();
        var user = new SimulatedUser(verified);
        var client = new PasskeyClient(store, new FixedClientContextProvider("https://login.example.com"), user);
        var verification = verified ? RpVerification.Required : RpVerification.Preferred;
        var options = rp.CreationOptions(verification, attestation);
        var originalOptionsJson = options.ToJson();
        using var originalOptions = JsonDocument.Parse(originalOptionsJson);
        Assert.Equal(attestation == AttestationConveyancePreference.Direct ? "direct" : "none",
            originalOptions.RootElement.GetProperty("attestation").GetString());

        // The consumer never constructs CBOR, COSE, authenticatorData or clientDataJSON.
        // Both client and independent RP use the original preference, including direct.
        var response = await client.RegisterAsync(originalOptionsJson, Token);
        var registered = await rp.VerifyRegistration(options, response.ToJson());
        Assert.Equal(originalOptionsJson, options.ToJson());
        Assert.Equal(1, user.Calls);
        Assert.Equal(response.Id, RelyingPartyFixture.Id(registered.Id));
        Assert.Equal("none", registered.AttestationFormat);
        Assert.Equal(0u, registered.SignCount);
        Assert.Equal(Guid.Empty, registered.AaGuid);
        Assert.True(registered.IsBackupEligible);
        Assert.False(registered.IsBackedUp);

        // A new SDK object shares the store without reconstructing protocol objects or importing a private key.
        var secondClient = new PasskeyClient(store, new FixedClientContextProvider("https://login.example.com"), new SimulatedUser(verified));
        var assertionOptions = rp.AssertionOptions(registered.Id, verification);
        var assertion = await secondClient.AuthenticateAsync(assertionOptions.ToJson(), Token);
        Assert.Equal(verified, (Base64Url.DecodeFromChars(assertion.Response.AuthenticatorData)[32] & 0x04) != 0);
        var accepted = await rp.VerifyAssertion(assertionOptions, assertion.ToJson(), registered);
        Assert.Equal(registered.Id, accepted.CredentialId);
        Assert.Equal(0u, accepted.SignCount);
        Assert.Equal(RelyingPartyFixture.Id(rp.User.Id), assertion.Response.UserHandle);
        Assert.DoesNotContain("PRIVATE KEY", response.ToJson() + assertion.ToJson());
        Assert.DoesNotContain("privateKey", response.ToJson() + assertion.ToJson());

        using var clientData = JsonDocument.Parse(Base64Url.DecodeFromChars(assertion.Response.ClientDataJson));
        Assert.Equal("webauthn.get", clientData.RootElement.GetProperty("type").GetString());
        Assert.Equal("https://login.example.com", clientData.RootElement.GetProperty("origin").GetString());
        Assert.False(clientData.RootElement.GetProperty("crossOrigin").GetBoolean());
        Assert.Equal(RelyingPartyFixture.Id(assertionOptions.Challenge), clientData.RootElement.GetProperty("challenge").GetString());
    }

    [Theory]
    [InlineData(AttestationConveyancePreference.None)]
    [InlineData(AttestationConveyancePreference.Direct)]
    public async Task PublicKeyEnvelopeAndDiscoverableLoginNeedNoLowLevelConsumerKnowledge(
        AttestationConveyancePreference attestation)
    {
        using var store = new InMemoryCredentialStore();
        var rp = new RelyingPartyFixture();
        var client = new PasskeyClient(store, new FixedClientContextProvider("https://login.example.com"), new SimulatedUser());
        var create = rp.CreationOptions(attestation: attestation);
        var json = JsonNode.Parse(create.ToJson())!;
        json["extensions"] = new JsonObject { ["credProps"] = true, ["futureOptionalExtension"] = new JsonObject { ["ignored"] = true } };
        var response = await client.RegisterAsync(new JsonObject { ["publicKey"] = json }.ToJsonString(), Token);
        var registered = await rp.VerifyRegistration(create, response.ToJson());
        Assert.True(response.ClientExtensionResults.GetProperty("credProps").GetProperty("rk").GetBoolean());
        Assert.False(response.ClientExtensionResults.TryGetProperty("futureOptionalExtension", out _));
        var get = rp.AssertionOptions();
        var assertion = await client.AuthenticateAsync(new JsonObject { ["publicKey"] = JsonNode.Parse(get.ToJson()) }.ToJsonString(), Token);
        await rp.VerifyAssertion(get, assertion.ToJson(), registered);
    }

    [Theory]
    [InlineData("challenge")]
    [InlineData("origin")]
    [InlineData("type")]
    [InlineData("authenticatorData")]
    [InlineData("signature")]
    [InlineData("userHandle")]
    public async Task IndependentRpRejectsTamperedAssertion(string field)
    {
        using var store = new InMemoryCredentialStore();
        var rp = new RelyingPartyFixture();
        var client = new PasskeyClient(store, new FixedClientContextProvider("https://login.example.com"), new SimulatedUser());
        var create = rp.CreationOptions();
        var registered = await rp.VerifyRegistration(create, (await client.RegisterAsync(create.ToJson(), Token)).ToJson());
        var get = rp.AssertionOptions(registered.Id);
        var assertion = await client.AuthenticateAsync(get.ToJson(), Token);
        await rp.VerifyAssertion(get, assertion.ToJson(), registered); // Prove the untampered setup is valid.
        var json = JsonNode.Parse(assertion.ToJson())!;
        if (field is "challenge" or "origin" or "type")
        {
            var data = JsonNode.Parse(Base64Url.DecodeFromChars(assertion.Response.ClientDataJson))!;
            data[field] = field switch
            {
                "challenge" => Base64Url.EncodeToString(new byte[32]),
                "origin" => "https://evil.example.net",
                _ => "webauthn.create"
            };
            json["response"]!["clientDataJSON"] = Base64Url.EncodeToString(Encoding.UTF8.GetBytes(data.ToJsonString()));
        }
        else
        {
            var bytes = Base64Url.DecodeFromChars(json["response"]![field]!.GetValue<string>());
            bytes[field == "authenticatorData" ? 0 : bytes.Length - 1] ^= 1;
            json["response"]![field] = Base64Url.EncodeToString(bytes);
        }
        await Assert.ThrowsAsync<Fido2VerificationException>(() => rp.VerifyAssertion(get, json.ToJsonString(), registered));
    }

    [Fact]
    public async Task IndependentRpRejectsDifferentRegisteredPublicKey()
    {
        using var store = new InMemoryCredentialStore();
        var rp = new RelyingPartyFixture();
        var client = new PasskeyClient(store, new FixedClientContextProvider("https://login.example.com"), new SimulatedUser());
        var firstOptions = rp.CreationOptions();
        var first = await rp.VerifyRegistration(firstOptions, (await client.RegisterAsync(firstOptions.ToJson(), Token)).ToJson());
        var get = rp.AssertionOptions(first.Id);
        var assertion = await client.AuthenticateAsync(get.ToJson(), Token);
        var secondOptions = rp.CreationOptions();
        var second = await rp.VerifyRegistration(secondOptions, (await client.RegisterAsync(secondOptions.ToJson(), Token)).ToJson());
        await Assert.ThrowsAsync<Fido2VerificationException>(() => rp.VerifyAssertion(get, assertion.ToJson(), first, second.PublicKey));
    }

    [Fact]
    public async Task DefaultInteractionRejectsSdkCall()
    {
        using var store = new InMemoryCredentialStore();
        var client = new PasskeyClient(store, new FixedClientContextProvider("https://login.example.com"));
        var error = await Assert.ThrowsAsync<PasskeyException>(() => client.RegisterAsync(new RelyingPartyFixture().CreationOptions().ToJson(), Token));
        Assert.Equal(PasskeyError.NotAllowed, error.Error);
        Assert.Empty(await store.FindAsync("example.com", Token));
    }

    [Fact]
    public async Task RequiredUvCannotBeSatisfiedByPresenceAlone()
    {
        using var store = new InMemoryCredentialStore();
        var rp = new RelyingPartyFixture();
        var client = new PasskeyClient(store, new FixedClientContextProvider("https://login.example.com"), new SimulatedUser(false));
        var error = await Assert.ThrowsAsync<PasskeyException>(() => client.RegisterAsync(rp.CreationOptions(RpVerification.Required).ToJson(), Token));
        Assert.Equal(PasskeyError.NotAllowed, error.Error);
        Assert.Empty(await store.FindAsync("example.com", Token));
    }
}
