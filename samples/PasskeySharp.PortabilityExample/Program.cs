using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text.Json;
using PasskeySharp.Core;
using PasskeySharp.PortabilityExample;
using PasskeySharp.WebAuthn;

if (args.Length < 2)
{
    Console.WriteLine("Commands: demo <new-directory> | measure <new-directory> | register/authenticate <database> <options.json> <origin> | export/import <database> <file.csv|file.xlsx>");
    Console.WriteLine("The default business database and exported tables contain UNENCRYPTED PRIVATE CREDENTIALS. demo/measure generate disposable synthetic credentials only.");
    return;
}
using var cancellation = new CancellationTokenSource(TimeSpan.FromMinutes(5));
var token = cancellation.Token;
if (args[0] == "measure") { await Measurements.RunAsync(args[1], token); return; }
if (args[0] == "demo")
{
    var root = NewDirectory(args[1]);
    var original = new BusinessCredentialStore(Path.Combine(root, "business.db"));
    foreach (var algorithm in new[] { -7, -257, -8 })
    {
        // SaveAsync commits the TEXT field before MakeCredentialAsync returns its registration response.
        await new SoftwareAuthenticator(original, SyntheticCredentials.Interaction).MakeCredentialAsync(new MakeCredentialRequest(
            "example.com", "Synthetic", new PasskeyUser(RandomNumberGenerator.GetBytes(32), "demo", "Demo"),
            RandomNumberGenerator.GetBytes(32), "https://example.com", [algorithm]), token);
    }
    var data = original.Export(token);
    CredentialTables.WriteCsv(Path.Combine(root, "credentials.csv"), data);
    CredentialTables.WriteXlsx(Path.Combine(root, "credentials.xlsx"), data);
    var restored = new BusinessCredentialStore(Path.Combine(root, "restored.db"));
    var result = restored.Import(CredentialTables.ReadXlsx(Path.Combine(root, "credentials.xlsx")), token);
    foreach (var info in await restored.FindAsync("example.com", token))
        await new SoftwareAuthenticator(restored, SyntheticCredentials.Interaction).GetAssertionAsync(new GetAssertionRequest(
            "example.com", RandomNumberGenerator.GetBytes(32), "https://example.com", [info.Id]), token);
    Console.WriteLine(JsonSerializer.Serialize(new { syntheticOnly = true, added = result.Added, authenticated = data.Count, directory = root,
        framework = System.Runtime.InteropServices.RuntimeInformation.FrameworkDescription,
        sdkSha256 = Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(typeof(PasskeyData).Assembly.Location))),
        openXmlLibraryRoundtrip = true, actualExcelUsed = false }));
    return;
}
if (args.Length < 3) throw new ArgumentException("Missing file or options argument.");
var store = new BusinessCredentialStore(args[1]);
if (args[0] == "export")
{
    var data = store.Export(token);
    if (Path.GetExtension(args[2]).Equals(".xlsx", StringComparison.OrdinalIgnoreCase)) CredentialTables.WriteXlsx(args[2], data);
    else CredentialTables.WriteCsv(args[2], data);
    Console.WriteLine($"Exported {data.Count} complete unencrypted credentials."); return;
}
if (args[0] == "import")
{
    var data = Path.GetExtension(args[2]).Equals(".xlsx", StringComparison.OrdinalIgnoreCase) ? CredentialTables.ReadXlsx(args[2]) : CredentialTables.ReadCsv(args[2]);
    var result = store.Import(data, token); Console.WriteLine($"Imported {result.Added}; already present {result.AlreadyPresent}."); return;
}
if (args.Length != 4 || args[0] is not ("register" or "authenticate")) throw new ArgumentException("Unknown command.");
var interaction = new CallbackUserInteraction(async (request, ct) =>
{
    Console.Error.WriteLine($"{request.Kind} for {request.RpId}. Type yes to consent. This example does not implement user verification.");
    var yes = await Console.In.ReadLineAsync(ct) == "yes";
    var selected = request.Candidates.Count == 1 ? request.Candidates[0].Id : null;
    if (request.Candidates.Count > 1)
    {
        for (var i = 0; i < request.Candidates.Count; i++) Console.Error.WriteLine($"{i + 1}: {request.Candidates[i].Id}");
        if (int.TryParse(await Console.In.ReadLineAsync(ct), out var choice) && choice >= 1 && choice <= request.Candidates.Count) selected = request.Candidates[choice - 1].Id;
    }
    return new UserInteractionResult(request.OperationId, yes, yes, false, selected);
});
var client = new PasskeyClient(store, new FixedClientContextProvider(args[3]), interaction);
var options = await File.ReadAllTextAsync(args[2], token);
Console.WriteLine(args[0] == "register" ? (await client.RegisterAsync(options, token)).ToJson() : (await client.AuthenticateAsync(options, token)).ToJson());

static string NewDirectory(string value)
{
    var path = Path.GetFullPath(value);
    if (Directory.Exists(path) && Directory.EnumerateFileSystemEntries(path).Any()) throw new IOException("Use an empty output directory.");
    Directory.CreateDirectory(path); return path;
}

internal static class Measurements
{
    internal static async Task RunAsync(string directory, CancellationToken token)
    {
        var path = Path.GetFullPath(directory);
        if (Directory.Exists(path) && Directory.EnumerateFileSystemEntries(path).Any()) throw new IOException("Use an empty output directory.");
        Directory.CreateDirectory(path);
        const string password = "Synthetic-vector-password!";
        var key = RandomNumberGenerator.GetBytes(32); var results = new List<object>(); var vectors = new List<object>();
        foreach (var (algorithm, bits, name) in new[] { (-7, 256, "ES256"), (-257, 2048, "RSA2048"), (-257, 4096, "RSA4096"), (-8, 256, "Ed25519") })
        {
            for (var sample = 0; sample < 21; sample++)
            {
                token.ThrowIfCancellationRequested();
                using var source = await SyntheticCredentials.CreateAsync(algorithm, bits == 4096, sample == 20, token);
                var plain = PasskeyData.SerializeUnencrypted(source);
                var protectedPassword = PasskeyData.SerializeWithPassword(source, password, cancellationToken: token);
                var protectedKey = PasskeyData.SerializeWithKey(source, key);
                using var p = PasskeyData.DeserializeWithPassword(protectedPassword, password, token);
                using var k = PasskeyData.DeserializeWithKey(protectedKey, key);
                if (plain != PasskeyData.SerializeUnencrypted(p) || plain != PasskeyData.SerializeUnencrypted(k)) throw new InvalidDataException("Payload mismatch.");
                var core = PasskeyData.SerializeUnencryptedBytes(source);
                var bytes = core.Length; CryptographicOperations.ZeroMemory(core);
                results.Add(new { algorithm = name, sample, longMetadata = sample == 20, plainBytes = bytes, plainChars = plain.Length,
                    passwordBytes = Base64Url.DecodeFromChars(protectedPassword.AsSpan(5)).Length, passwordChars = protectedPassword.Length,
                    keyBytes = Base64Url.DecodeFromChars(protectedKey.AsSpan(5)).Length, keyChars = protectedKey.Length });
                if (sample == 0) vectors.Add(new { algorithm = name, credentialId = source.Info.Id, spki = Base64Url.EncodeToString(source.ExportSubjectPublicKeyInfo()),
                    plain, password = protectedPassword, externalKey = protectedKey });
            }
            Console.WriteLine($"Measured {name}: 20 normal + 1 long-metadata synthetic credentials.");
        }
        var json = new JsonSerializerOptions { WriteIndented = true };
        await File.WriteAllTextAsync(Path.Combine(path, "measurements.json"), JsonSerializer.Serialize(new { runtime = Environment.Version.ToString(),
            name = "alice@example.com", displayName = "Alice", credentialIdBytes = 32, userHandleBytes = 32,
            longNames = "341 U+754C name chars (1023 UTF-8 bytes), 256 emoji (1024 UTF-8 bytes), 64-byte user handle", results }, json), token);
        await File.WriteAllTextAsync(Path.Combine(path, "vectors.json"), JsonSerializer.Serialize(new { warning = "PUBLIC SYNTHETIC PRIVATE KEYS. NEVER USE AS REAL CREDENTIALS.",
            password, key = Base64Url.EncodeToString(key), vectors }, json), token);
        CryptographicOperations.ZeroMemory(key);
    }
}
