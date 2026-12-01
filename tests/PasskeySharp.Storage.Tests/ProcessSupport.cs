using System.Diagnostics;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;

namespace PasskeySharp.Storage.Tests;

internal sealed class ChildProcess : IAsyncDisposable
{
    internal Process Process { get; }
    internal Task<string> Output { get; }
    internal Task<string> Error { get; }
    internal TaskCompletionSource<string> Checkpoint { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
    internal ChildProcess(string assembly, params string[] arguments)
    {
        var start = new ProcessStartInfo("dotnet") { UseShellExecute = false, RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true, CreateNoWindow = true };
        start.ArgumentList.Add(assembly);
        foreach (var argument in arguments) start.ArgumentList.Add(argument);
        Process = Process.Start(start)!;
        Output = Capture(Process.StandardOutput);
        Error = Process.StandardError.ReadToEndAsync();
    }
    private async Task<string> Capture(StreamReader reader)
    {
        var text = new System.Text.StringBuilder();
        while (await reader.ReadLineAsync() is { } line)
        {
            text.AppendLine(line);
            if (line.StartsWith("CHECKPOINT ", StringComparison.Ordinal)) Checkpoint.TrySetResult(line);
        }
        return text.ToString();
    }
    internal async Task<string> Finish(CancellationToken token)
    {
        await Process.WaitForExitAsync(token).WaitAsync(TimeSpan.FromSeconds(50), token);
        var output = await Output;
        var error = await Error;
        if (Process.ExitCode != 0) throw new InvalidOperationException("Child failed: " + error);
        return output;
    }
    internal async Task Stop()
    {
        if (!Process.HasExited) Process.Kill(entireProcessTree: true);
        await Process.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(10));
    }
    public async ValueTask DisposeAsync() { await Stop(); Process.Dispose(); }
}

internal sealed class RpProcess : IAsyncDisposable
{
    private readonly string _directory;
    private readonly string _host;
    private readonly string _rpId;
    private readonly int _challengeSeconds;
    private readonly string _pfx;
    private ChildProcess? _process;
    internal string Pin { get; }
    internal string Origin { get; private set; } = "";
    internal int Pid => _process!.Process.Id;
    internal RpProcess(string directory, string host = "localhost", string rpId = "localhost", int challengeSeconds = 120)
    {
        _directory = directory; _host = host; _rpId = rpId; _challengeSeconds = challengeSeconds;
        Directory.CreateDirectory(directory);
        _pfx = Path.Combine(directory, "test-only-tls.pfx");
        using var key = RSA.Create(2048);
        var request = new CertificateRequest("CN=" + host, key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var names = new SubjectAlternativeNameBuilder();
        names.AddDnsName(host);
        request.CertificateExtensions.Add(names.Build());
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, false));
        using var certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddDays(1));
        File.WriteAllBytes(_pfx, certificate.Export(X509ContentType.Pfx)); // Isolated, disposable server TLS key; not a passkey credential.
        Pin = Convert.ToHexString(SHA256.HashData(certificate.RawData));
    }
    internal async Task Start(CancellationToken token)
    {
        var ready = Path.Combine(_directory, Guid.NewGuid().ToString("N") + ".ready.json");
        _process = new ChildProcess(ProjectAssembly("samples", "PasskeySharp.Demo.RelyingParty", "net10.0"),
            "--Database", Path.Combine(_directory, "rp.db"), "--Certificate", _pfx,
            "--OriginHost", _host, "--RpId", _rpId, "--Port", "0", "--ReadyFile", ready,
            "--ChallengeSeconds", _challengeSeconds.ToString(), "--ShutdownOnStdin", "true",
            "--Logging:LogLevel:Microsoft.AspNetCore.Server.Kestrel", "Debug");
        var stopwatch = Stopwatch.StartNew();
        while (true)
        {
            if (_process.Process.HasExited) throw new InvalidOperationException(await _process.Error + await _process.Output);
            if (stopwatch.Elapsed > TimeSpan.FromSeconds(60))
            {
                await _process.Stop();
                var diagnostic = await _process.Error + await _process.Output;
                if (diagnostic.Length > 4096) diagnostic = diagnostic[^4096..];
                throw new TimeoutException("RP did not signal readiness within 60 seconds. " + diagnostic);
            }
            if (File.Exists(ready))
            {
                try
                {
                    using var json = JsonDocument.Parse(await File.ReadAllTextAsync(ready, token));
                    Origin = json.RootElement.GetProperty("origin").GetString()!;
                    break;
                }
                catch (Exception error) when (error is IOException or JsonException) { }
            }
            await Task.Delay(30, token);
        }
    }
    internal async Task Restart(CancellationToken token) { await StopAndRecord(); await Start(token); }
    private async Task StopAndRecord()
    {
        if (_process is null) return;
        var child = _process;
        _process = null;
        var pid = child.Process.Id;
        if (!child.Process.HasExited)
        {
            await child.Process.StandardInput.WriteLineAsync("stop");
            await child.Process.StandardInput.FlushAsync();
            try { await child.Process.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(5)); }
            catch (TimeoutException) { await child.Stop(); }
        }
        await File.WriteAllTextAsync(Path.Combine(_directory, "rp-" + pid + ".log"), await child.Output + await child.Error, CancellationToken.None);
        await child.DisposeAsync();
    }
    internal static string ProjectAssembly(string folder, string name, string? framework = null)
    {
        var directory = new DirectoryInfo(AppContext.BaseDirectory);
        var tfm = framework ?? directory.Name;
        var configuration = directory.Parent!.Name;
        var root = directory;
        while (root is not null && !File.Exists(Path.Combine(root.FullName, "PasskeySharp.slnx"))) root = root.Parent;
        return Path.Combine(root!.FullName, folder, name, "bin", configuration, tfm, name + ".dll");
    }
    public async ValueTask DisposeAsync() => await StopAndRecord();
}
