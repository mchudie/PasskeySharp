using System.Diagnostics;
using System.Text.Json;
using PasskeySharp.Core;
using PasskeySharp.WebAuthn;

namespace PasskeySharp.IntegrationTests;

public sealed class PythonVerifierTests
{
    [Theory]
    [InlineData(-7)]
    [InlineData(-257)]
    [InlineData(-8)]
    public async Task PythonFido2IndependentlyVerifiesEveryAlgorithm(int algorithm)
    {
        var token = TestContext.Current.CancellationToken;
        var root = new DirectoryInfo(AppContext.BaseDirectory);
        while (root is not null && !File.Exists(Path.Combine(root.FullName, "PasskeySharp.slnx"))) root = root.Parent;
        Assert.NotNull(root);
        var project = Path.Combine(root.FullName, "eng", "python-verifier");
        var python = Environment.GetEnvironmentVariable("PASSKEYSHARP_PYTHON")
            ?? Path.Combine(project, ".venv", OperatingSystem.IsWindows() ? "Scripts/python.exe" : "bin/python");
        Assert.True(File.Exists(python), "Run uv sync --locked --project eng/python-verifier before the full test suite.");
        var start = new ProcessStartInfo(python) { UseShellExecute = false, CreateNoWindow = true,
            RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true };
        start.ArgumentList.Add("-u"); start.ArgumentList.Add(Path.Combine(project, "verify.py")); start.ArgumentList.Add(algorithm.ToString());
        using var process = Process.Start(start)!;
        var error = process.StandardError.ReadToEndAsync(token);
        try
        {
            using var store = new InMemoryCredentialStore();
            var client = new PasskeyClient(store, new FixedClientContextProvider("https://login.example.com"), new SimulatedUser(true));
            var creation = await Next();
            await process.StandardInput.WriteLineAsync((await client.RegisterAsync(creation, token)).ToJson().AsMemory(), token);
            var request = await Next();
            await process.StandardInput.WriteLineAsync((await client.AuthenticateAsync(request, token)).ToJson().AsMemory(), token);
            var report = await Next();
            process.StandardInput.Close();
            await process.WaitForExitAsync(token).WaitAsync(TimeSpan.FromSeconds(30), token);
            Assert.True(process.ExitCode == 0, await error);
            using var result = JsonDocument.Parse(report);
            Assert.True(result.RootElement.GetProperty("passed").GetBoolean());
            Assert.Equal("2.2.1", result.RootElement.GetProperty("version").GetString());
            var directory = Path.Combine(root.FullName, "artifacts", "validation", "phase-4"); Directory.CreateDirectory(directory);
            await File.WriteAllTextAsync(Path.Combine(directory, $"python-{algorithm}-{new DirectoryInfo(AppContext.BaseDirectory).Name}.json"), report, token);
        }
        finally
        {
            if (!process.HasExited) { process.Kill(entireProcessTree: true); await process.WaitForExitAsync(CancellationToken.None); }
        }
        async Task<string> Next()
            => await process.StandardOutput.ReadLineAsync(token).AsTask().WaitAsync(TimeSpan.FromSeconds(30), token)
                ?? throw new InvalidOperationException("Independent verifier stopped: " + await error);
    }
}
