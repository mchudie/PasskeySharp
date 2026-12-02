using System.Text.Json;
using System.Text.Json.Nodes;
using Fido2NetLib;
using Fido2NetLib.Objects;
using PasskeySharp.Core;
using PasskeySharp.WebAuthn;

namespace PasskeySharp.IntegrationTests;

public sealed class AlgorithmCompatibilityTests
{
    [Theory]
    [InlineData(-7)]
    [InlineData(-257)]
    [InlineData(-8)]
    public async Task EveryAlgorithmRegistersRestoresAndAuthenticatesWithIndependentFido2(int algorithm)
    {
        using var store = new InMemoryCredentialStore();
        var rp = new RelyingPartyFixture();
        var node = JsonNode.Parse(rp.CreationOptions().ToJson())!;
        node["pubKeyCredParams"] = new JsonArray(new JsonObject { ["type"] = "public-key", ["alg"] = algorithm });
        var options = JsonSerializer.Deserialize<CredentialCreateOptions>(node.ToJsonString())!;
        var client = new PasskeyClient(store, new FixedClientContextProvider("https://login.example.com"), new SimulatedUser(true));
        var created = await client.RegisterAsync(options.ToJson(), TestContext.Current.CancellationToken);
        Assert.Equal(algorithm, created.Response.PublicKeyAlgorithm);
        var registered = await rp.VerifyRegistration(options, created.ToJson());
        using var original = await store.ReadAsync("example.com", created.Id, TestContext.Current.CancellationToken);
        var key = System.Security.Cryptography.RandomNumberGenerator.GetBytes(32);
        try
        {
            using var restored = CredentialSource.FromProtectedStorage(original!.ProtectForStorage(key, "test-context"u8), key, "test-context"u8);
            Assert.Equal(algorithm, restored.Info.Algorithm);
            using var reopened = new InMemoryCredentialStore();
            await reopened.SaveAsync(restored, [], TestContext.Current.CancellationToken);
            var after = new PasskeyClient(reopened, new FixedClientContextProvider("https://login.example.com"), new SimulatedUser(true));
            foreach (var id in new byte[]?[] { registered.Id, null })
            {
                var request = rp.AssertionOptions(id);
                var assertion = await after.AuthenticateAsync(request.ToJson(), TestContext.Current.CancellationToken);
                await rp.VerifyAssertion(request, assertion.ToJson(), registered);
            }
        }
        finally { System.Security.Cryptography.CryptographicOperations.ZeroMemory(key); }
    }
}
