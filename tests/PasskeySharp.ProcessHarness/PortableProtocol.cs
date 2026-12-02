using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text.Json;
using PasskeySharp.Core;
using PasskeySharp.PortabilityExample;
using PasskeySharp.WebAuthn;

internal static class PortableProtocol
{
    internal static async Task<int> Run(string[] args, CancellationToken token)
    {
        var password = (await Console.In.ReadLineAsync(token) ?? "").ToCharArray();
        var keyText = await Console.In.ReadLineAsync(token) ?? "";
        var key = keyText.Length == 0 ? [] : Base64Url.DecodeFromChars(keyText);
        var options = await Console.In.ReadLineAsync(token) ?? throw new InvalidDataException("Missing RP options.");
        var mode = Enum.Parse<PasskeyDataProtection>(args[2]);
        try
        {
            string Serialize(CredentialSource source) => mode switch
            {
                PasskeyDataProtection.Unencrypted => PasskeyData.SerializeUnencrypted(source),
                PasskeyDataProtection.Password => PasskeyData.SerializeWithPassword(source, password, cancellationToken: token),
                _ => PasskeyData.SerializeWithKey(source, key)
            };
            CredentialSource Deserialize(string data) => mode switch
            {
                PasskeyDataProtection.Unencrypted => PasskeyData.DeserializeUnencrypted(data),
                PasskeyDataProtection.Password => PasskeyData.DeserializeWithPassword(data, password, token),
                _ => PasskeyData.DeserializeWithKey(data, key)
            };
            string response;
            if (args[0] == "portable-register")
            {
                var store = new BusinessCredentialStore(args[1], Serialize, Deserialize);
                var client = new PasskeyClient(store, new FixedClientContextProvider("https://login.example.com"), SyntheticCredentials.Interaction);
                response = (await client.RegisterAsync(options, token)).ToJson();
                var data = store.Export(token).Single();
                await File.WriteAllTextAsync(args[3], data, token);
                // A separately opened database must already contain the committed registration.
                if (new BusinessCredentialStore(args[1], Serialize, Deserialize).Export(token).Single() != data) throw new InvalidDataException("Not persisted.");
            }
            else
            {
                // This process receives ONLY the exported string file, unlock material when applicable, and NEW RP options.
                var data = await File.ReadAllTextAsync(args[1], token);
                using var source = Deserialize(data); using var store = new InMemoryCredentialStore();
                await store.SaveAsync(source, [], token);
                var client = new PasskeyClient(store, new FixedClientContextProvider("https://login.example.com"), SyntheticCredentials.Interaction);
                response = (await client.AuthenticateAsync(options, token)).ToJson();
                if (await File.ReadAllTextAsync(args[1], token) != data) throw new InvalidDataException("Authentication changed PasskeyData.");
            }
            Console.WriteLine(JsonSerializer.Serialize(new { response = JsonSerializer.Deserialize<JsonElement>(response), pid = Environment.ProcessId }));
            return 0;
        }
        finally { Array.Clear(password); CryptographicOperations.ZeroMemory(key); }
    }
}
