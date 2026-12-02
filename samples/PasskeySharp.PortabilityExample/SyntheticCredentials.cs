using System.Buffers.Text;
using System.Formats.Cbor;
using System.Security.Cryptography;
using PasskeySharp.Core;

namespace PasskeySharp.PortabilityExample;

// Explicit synthetic demo/measurement paths only. Never used by the interactive register/authenticate commands.
public static class SyntheticCredentials
{
    public static IUserInteraction Interaction { get; } = new CallbackUserInteraction((request, token) =>
    {
        token.ThrowIfCancellationRequested();
        return ValueTask.FromResult(new UserInteractionResult(request.OperationId, true, true, true));
    });

    public static async Task<CredentialSource> CreateAsync(int algorithm, bool rsa4096 = false, bool longMetadata = false,
        CancellationToken token = default)
    {
        var user = new PasskeyUser(RandomNumberGenerator.GetBytes(longMetadata ? 64 : 32),
            longMetadata ? new string('界', 341) : "alice@example.com",
            longMetadata ? string.Concat(Enumerable.Repeat("😀", 256)) : "Alice");
        if (!rsa4096)
        {
            using var store = new InMemoryCredentialStore();
            var created = await new SoftwareAuthenticator(store, Interaction).MakeCredentialAsync(
                new MakeCredentialRequest("example.com", "Synthetic", user, RandomNumberGenerator.GetBytes(32), "https://example.com", [algorithm]), token);
            return (await store.ReadAsync("example.com", created.CredentialId, token))!;
        }
        // The SDK generates RSA-2048. This independent fixture encoder exercises IMPORT of supported RSA-4096.
        using var rsa = RSA.Create(4096); var pkcs8 = rsa.ExportPkcs8PrivateKey();
        var writer = new CborWriter(CborConformanceMode.Ctap2Canonical);
        byte[]? core = null;
        try
        {
            writer.WriteStartArray(9); writer.WriteInt32(1); writer.WriteByteString(RandomNumberGenerator.GetBytes(32));
            writer.WriteTextString("example.com"); writer.WriteByteString(user.UserHandle); writer.WriteTextString(user.Name); writer.WriteTextString(user.DisplayName);
            writer.WriteInt32(1); writer.WriteInt32(-257); writer.WriteByteString(pkcs8); writer.WriteEndArray(); core = writer.Encode();
            return PasskeyData.DeserializeUnencryptedBytes(core);
        }
        finally { CryptographicOperations.ZeroMemory(pkcs8); if (core is not null) CryptographicOperations.ZeroMemory(core); writer.Reset(); }
    }
}
