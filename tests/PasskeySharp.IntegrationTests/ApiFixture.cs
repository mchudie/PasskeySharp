using System.Collections.Concurrent;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using PasskeySharp.Api;

namespace PasskeySharp.IntegrationTests;

[CollectionDefinition("Local API", DisableParallelization = true)]
public sealed class LocalApiCollection;

internal sealed class ApiFixture : IAsyncDisposable
{
    internal static CancellationToken Token => TestContext.Current.CancellationToken;
    internal string DirectoryPath { get; } = Path.Combine(Path.GetTempPath(), "PasskeySharp-Api-" + Guid.NewGuid().ToString("N"));
    internal char[] Password { get; } = "disposable-api-test-password".ToCharArray();
    internal char[] BackupPassword { get; } = "disposable-api-backup-password".ToCharArray();
    internal ApiRuntime Runtime { get; private set; } = null!;
    internal WebApplication App { get; private set; } = null!;
    internal HttpClient Client { get; private set; } = null!;
    internal string AccessToken { get; private set; } = "";
    internal string ApplicationId { get; private set; } = "";
    internal Func<LocalPrompt, CancellationToken, ValueTask<LocalApproval>> Approval { get; set; }
    internal int PromptCount;
    internal RecordingLog Logs { get; } = new();

    private ApiFixture() => Approval = Approve;
    internal ValueTask<LocalApproval> Approve(LocalPrompt prompt, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        return ValueTask.FromResult(new LocalApproval(true, prompt.NeedPassword ? (char[])Password.Clone() : null,
            prompt.NeedBackupPassword ? (char[])BackupPassword.Clone() : null, prompt.Ceremony?.Candidates.FirstOrDefault()?.Id));
    }

    internal static async Task<ApiFixture> Create(bool unlocked = true, string[]? scopes = null)
    {
        var fixture = new ApiFixture();
        try
        {
            await ApiRuntime.InitializeAsync(fixture.DirectoryPath, fixture.Password, Token);
            await fixture.Start(unlocked, scopes);
            return fixture;
        }
        catch { await fixture.DisposeAsync(); throw; }
    }

    private async Task Start(bool unlocked, string[]? scopes = null)
    {
        Runtime = await ApiRuntime.OpenAsync(DirectoryPath, (prompt, ct) => { Interlocked.Increment(ref PromptCount); return Approval(prompt, ct); }, Token);
        if (AccessToken.Length == 0)
        {
            var pairing = Runtime.Pairings.Add("Disposable API consumer", "https://login.example.com", "example.com", scopes ?? ApiScopes.All);
            AccessToken = pairing.Token; ApplicationId = pairing.Application.Record.Id;
        }
        if (unlocked) await Runtime.Vault.UnlockAsync(Password, Token);
        var builder = WebApplication.CreateBuilder(new WebApplicationOptions { Args = [], EnvironmentName = "Production", ApplicationName = typeof(ApiRuntime).Assembly.FullName });
        builder.WebHost.UseTestServer();
        builder.Services.AddSingleton<IStartupFilter>(new LoopbackForTestServer());
        builder.Logging.ClearProviders(); builder.Logging.AddProvider(Logs);
        App = ApiApplication.Build(builder, Runtime, ApiApplication.DefaultPort);
        await App.StartAsync(Token);
        Client = NewClient(AccessToken);
    }

    internal HttpClient NewClient(string? accessToken)
    {
        var client = App.GetTestClient(); client.BaseAddress = new Uri($"https://localhost:{ApiApplication.DefaultPort}");
        if (accessToken is not null) client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", accessToken);
        return client;
    }

    internal async Task Restart()
    {
        Client.Dispose(); await App.StopAsync(Token); await App.DisposeAsync(); await Runtime.DisposeAsync();
        await Start(unlocked: false);
    }

    internal async Task<OperationReceipt> StartOperation(string route, string? options = null, HttpClient? client = null)
    {
        using var content = new StringContent(options is null ? "{}" : "{\"options\":" + options + "}", Encoding.UTF8, "application/json");
        using var response = await (client ?? Client).PostAsync(route, content, Token);
        Assert.Equal(HttpStatusCode.Accepted, response.StatusCode);
        return (await response.Content.ReadFromJsonAsync<OperationReceipt>(cancellationToken: Token))!;
    }

    internal async Task<OperationStatus> Wait(OperationReceipt receipt)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(Token); timeout.CancelAfter(TimeSpan.FromSeconds(60));
        while (true)
        {
            var status = (await Client.GetFromJsonAsync<OperationStatus>($"/v1/operations/{receipt.OperationId}", timeout.Token))!;
            if (status.State is "succeeded" or "failed" or "cancelled" or "expired") return status;
            await Task.Delay(500, timeout.Token); // Match the native sample; polling must respect the real 300/minute limit on slower runners.
        }
    }

    internal async Task<string> Run(string route, string? options = null)
    {
        var receipt = await StartOperation(route, options); var status = await Wait(receipt);
        Assert.True(status.State == "succeeded", JsonSerializer.Serialize(status));
        using var response = await Client.PostAsJsonAsync($"/v1/operations/{receipt.OperationId}/result", new { }, Token);
        response.EnsureSuccessStatusCode(); return await response.Content.ReadAsStringAsync(Token);
    }

    public async ValueTask DisposeAsync()
    {
        Client?.Dispose();
        if (App is not null) { await App.StopAsync(CancellationToken.None); await App.DisposeAsync(); }
        if (Runtime is not null) await Runtime.DisposeAsync();
        Array.Clear(Password); Array.Clear(BackupPassword);
        if (Directory.Exists(DirectoryPath)) Directory.Delete(DirectoryPath, recursive: true);
    }

    private sealed class LoopbackForTestServer : IStartupFilter
    {
        public Action<IApplicationBuilder> Configure(Action<IApplicationBuilder> next) => app =>
        {
            app.Use((context, continuation) => { context.Connection.RemoteIpAddress ??= IPAddress.Loopback; return continuation(context); }); next(app);
        };
    }
}

internal sealed class RecordingLog : ILoggerProvider
{
    internal ConcurrentQueue<string> Messages { get; } = new();
    internal Action<EventId>? OnEvent { get; set; }
    public ILogger CreateLogger(string categoryName) => new Sink(this);
    public void Dispose() { }
    private sealed class Sink(RecordingLog owner) : ILogger
    {
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(LogLevel logLevel) => true;
        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
        { owner.Messages.Enqueue(formatter(state, exception)); owner.OnEvent?.Invoke(eventId); }
    }
}
