using System.Diagnostics;

namespace PasskeySharp.IntegrationTests;

[Collection("Local API")]
public sealed class ApiPythonClientTests
{
    [Fact]
    public async Task NativePythonClientRejectsForeignEndpointsAndHttpsRedirects()
    {
        var token = TestContext.Current.CancellationToken;
        var root = new DirectoryInfo(AppContext.BaseDirectory);
        while (root is not null && !File.Exists(Path.Combine(root.FullName, "PasskeySharp.slnx"))) root = root.Parent;
        Assert.NotNull(root);
        var project = Path.Combine(root.FullName, "eng", "python-verifier");
        var python = Environment.GetEnvironmentVariable("PASSKEYSHARP_PYTHON")
            ?? Path.Combine(project, ".venv", OperatingSystem.IsWindows() ? "Scripts/python.exe" : "bin/python");
        var start = new ProcessStartInfo(python) { UseShellExecute = false, CreateNoWindow = true, RedirectStandardError = true, RedirectStandardOutput = true };
        start.ArgumentList.Add(Path.Combine(project, "test_api_client.py"));
        using var process = Process.Start(start)!;
        var output = process.StandardOutput.ReadToEndAsync(token); var error = process.StandardError.ReadToEndAsync(token);
        try
        {
            await process.WaitForExitAsync(token).WaitAsync(TimeSpan.FromSeconds(30), token);
            Assert.True(process.ExitCode == 0, await output + await error);
        }
        finally { if (!process.HasExited) { process.Kill(entireProcessTree: true); await process.WaitForExitAsync(CancellationToken.None); } }
    }
}
