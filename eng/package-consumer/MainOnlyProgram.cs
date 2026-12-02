using System.Text.Json;
using PasskeySharp.Core;
using PasskeySharp.WebAuthn;

using var assets = JsonDocument.Parse(File.ReadAllText(Path.Combine(args[0], "obj", "project.assets.json")));
var libraries = assets.RootElement.GetProperty("libraries").EnumerateObject().Select(p => p.Name).ToArray();
if (libraries.Any(name => name.Contains("Sqlite", StringComparison.OrdinalIgnoreCase)
    || name.StartsWith("Microsoft.AspNetCore", StringComparison.OrdinalIgnoreCase) || name.StartsWith("PasskeySharp.Api/", StringComparison.Ordinal)
    || name.StartsWith("DocumentFormat.OpenXml", StringComparison.OrdinalIgnoreCase)))
    throw new InvalidOperationException("Installing only PasskeySharp brought in a database, HTTP host or spreadsheet dependency.");
foreach (var framework in assets.RootElement.GetProperty("project").GetProperty("frameworks").EnumerateObject())
    if (framework.Value.TryGetProperty("frameworkReferences", out var references) && references.TryGetProperty("Microsoft.AspNetCore.App", out _))
        throw new InvalidOperationException("Installing only PasskeySharp requires the ASP.NET shared framework.");
using var store = new InMemoryCredentialStore();
var client = new PasskeyClient(store, new FixedClientContextProvider("https://example.com"));
Console.WriteLine(JsonSerializer.Serialize(new { package = "PasskeySharp", mainOnly = true, sqliteDependencies = false, aspNetCoreDependencies = false,
    passkeyDataApi = typeof(PasskeyData).FullName, spreadsheetDependencies = false,
    framework = System.Runtime.InteropServices.RuntimeInformation.FrameworkDescription, libraries, loadedAssembly = typeof(PasskeyClient).Assembly.Location, passed = true }));
