using System.Text.Json;
using PasskeySharp.Core;
using PasskeySharp.WebAuthn;

using var assets = JsonDocument.Parse(File.ReadAllText(Path.Combine(args[0], "obj", "project.assets.json")));
var libraries = assets.RootElement.GetProperty("libraries").EnumerateObject().Select(p => p.Name).ToArray();
if (libraries.Any(name => name.Contains("Sqlite", StringComparison.OrdinalIgnoreCase) || name.StartsWith("BouncyCastle.", StringComparison.OrdinalIgnoreCase)))
    throw new InvalidOperationException("Installing only PasskeySharp brought in a SQLite vault dependency.");
using var store = new InMemoryCredentialStore();
var client = new PasskeyClient(store, new FixedClientContextProvider("https://example.com"));
Console.WriteLine(JsonSerializer.Serialize(new { package = "PasskeySharp", mainOnly = true, sqliteDependencies = false,
    framework = System.Runtime.InteropServices.RuntimeInformation.FrameworkDescription, libraries, loadedAssembly = typeof(PasskeyClient).Assembly.Location, passed = true }));
