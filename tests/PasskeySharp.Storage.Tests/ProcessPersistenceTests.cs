using System.Net;
using System.Text.Json;
using System.Text.Json.Nodes;
using PasskeySharp.Core;
using PasskeySharp.Storage.Sqlite;
using PasskeySharp.TestSupport;

namespace PasskeySharp.Storage.Tests;

public sealed class ProcessPersistenceTests
{
    private static CancellationToken Token => TestContext.Current.CancellationToken;

    private static async Task<JsonElement> RunClient(VaultFixture fixture, RpProcess rp, string operation, string account)
    {
        await using var child = new ChildProcess(RpProcess.ProjectAssembly("tests", "PasskeySharp.ProcessHarness"),
            operation, fixture.Path, rp.Origin, rp.Pin, account);
        await child.Process.StandardInput.WriteLineAsync(fixture.Password.AsMemory(), Token);
        child.Process.StandardInput.Close();
        var text = await child.Finish(Token);
        return JsonSerializer.Deserialize<JsonElement>(text);
    }

    [Fact]
    public async Task BothProcessesRestartAndOriginalCredentialsLoginAcrossAccountsAndRps()
    {
        await using var f = await VaultFixture.Create();
        await using var firstRp = new RpProcess(Path.Combine(f.DirectoryPath, "rp-one"));
        await firstRp.Start(Token);
        using (var page = new DemoHttp(firstRp.Origin, firstRp.Pin))
        {
            var html = await page.Http.GetStringAsync("/", Token);
            Assert.Contains("本地注册与登录验证", html);
            Assert.Contains("显式 JSON", html);
        }
        var alice = await RunClient(f, firstRp, "register", "alice");
        var bob = await RunClient(f, firstRp, "register", "bob");
        var oldServer = firstRp.Pid;
        await firstRp.Restart(Token); // Both client processes have already exited.
        Assert.NotEqual(oldServer, firstRp.Pid);
        var aliceLogin = await RunClient(f, firstRp, "authenticate", "alice");
        var bobLogin = await RunClient(f, firstRp, "authenticate", "bob");
        Assert.Equal(alice.GetProperty("credentialId").GetString(), aliceLogin.GetProperty("credentialId").GetString());
        Assert.Equal(bob.GetProperty("credentialId").GetString(), bobLogin.GetProperty("credentialId").GetString());
        Assert.NotEqual(alice.GetProperty("pid").GetInt32(), aliceLogin.GetProperty("pid").GetInt32());
        Assert.Equal("alice", aliceLogin.GetProperty("account").GetString());
        Assert.Equal("bob", bobLogin.GetProperty("account").GetString());

        await using var otherRp = new RpProcess(Path.Combine(f.DirectoryPath, "rp-two"), "login.example.net", "example.net");
        await otherRp.Start(Token);
        var other = await RunClient(f, otherRp, "register", "alice");
        await otherRp.Restart(Token);
        var otherLogin = await RunClient(f, otherRp, "authenticate", "alice");
        Assert.Equal(other.GetProperty("credentialId").GetString(), otherLogin.GetProperty("credentialId").GetString());
        Assert.NotEqual(alice.GetProperty("credentialId").GetString(), other.GetProperty("credentialId").GetString());
        Assert.Equal(2, (await f.Vault.FindAsync("localhost", Token)).Count);
        Assert.Single(await f.Vault.FindAsync("example.net", Token));
        var evidence = new { firstRpRestarted = oldServer != firstRp.Pid, alice, aliceLogin, bob, bobLogin, other, otherLogin, privateKeysOnRp = false };
        await File.WriteAllTextAsync(Path.Combine(f.DirectoryPath, "restart-evidence.json"), JsonSerializer.Serialize(evidence, new JsonSerializerOptions { WriteIndented = true }), Token);
        await firstRp.DisposeAsync();
        await otherRp.DisposeAsync(); // Finish capturing actual RP logs before scanning every test artifact, including TLS test files.
        using var scanner = new SecretScan(f);
        await scanner.CheckDirectory(f.DirectoryPath, Token);
    }

    [Theory]
    [InlineData("BeforeCommit", false)]
    [InlineData("AfterCommit", true)]
    public async Task ProcessKillHasTheDocumentedAtomicCommitBoundary(string phase, bool committed)
    {
        await using var f = await VaultFixture.Create();
        var rp = new RpFixture();
        var options = rp.Creation();
        var json = JsonNode.Parse(options.ToJson())!;
        json["user"]!["id"] = "AQ"; // Match the crash writer's account so it exercises replacement.
        var existing = await f.Client().RegisterAsync(json.ToJsonString(), Token);
        await using (var child = new ChildProcess(RpProcess.ProjectAssembly("tests", "PasskeySharp.ProcessHarness"), "crash-write", f.Path, phase))
        {
            await child.Process.StandardInput.WriteLineAsync(f.Password.AsMemory(), Token);
            child.Process.StandardInput.Close();
            var checkpoint = await child.Checkpoint.Task.WaitAsync(TimeSpan.FromSeconds(15), Token);
            Assert.Equal("CHECKPOINT " + phase, checkpoint);
            await child.Stop();
        }
        try { await f.Reopen(); }
        catch (Microsoft.Data.Sqlite.SqliteException error)
        {
            throw new InvalidOperationException($"Crash reopen failed: SQLite {error.SqliteErrorCode}, extended {error.SqliteExtendedErrorCode}.", error);
        }
        await f.Vault.UnlockAsync(f.Password, Token);
        var recovered = Assert.Single(await f.Vault.FindAsync("example.com", Token));
        Assert.Equal(committed, recovered.Id != existing.Id);
        Assert.Equal(recovered.Id, (await f.Client().AuthenticateAsync(rp.Request().ToJson(), Token)).Id);
    }

    [Fact]
    public async Task SeparateWriterProcessesDoNotLoseCredentials()
    {
        await using var f = await VaultFixture.Create();
        var workers = new[] { 11, 12, 13 }.Select(value => Run(value)).ToArray();
        await Task.WhenAll(workers);
        Assert.Equal(3, (await f.Vault.FindAsync("example.com", Token)).Count);
        async Task Run(int user)
        {
            var id = System.Buffers.Text.Base64Url.EncodeToString(BitConverter.GetBytes(user));
            await using var child = new ChildProcess(RpProcess.ProjectAssembly("tests", "PasskeySharp.ProcessHarness"), "write", f.Path, id);
            await child.Process.StandardInput.WriteLineAsync(f.Password.AsMemory(), Token);
            child.Process.StandardInput.Close();
            await child.Finish(Token);
        }
    }

    [Fact]
    public async Task RpRejectsReplaysExpiredChallengesCrossSessionsAndUnauthenticatedRegistration()
    {
        await using var f = await VaultFixture.Create();
        await using var rp = new RpProcess(Path.Combine(f.DirectoryPath, "rp"), challengeSeconds: 3);
        await rp.Start(Token);
        using var first = new DemoHttp(rp.Origin, rp.Pin);
        var options = await first.Begin("registration", "alice", Token);
        var response = await f.Client(rp.Origin).RegisterAsync(options.ToJsonString(), Token);
        await first.Complete("registration", options, response.ToJson(), Token);
        using (var replay = await first.Post("/api/registration/complete", Body(options, response.ToJson()), Token))
            Assert.Equal(HttpStatusCode.BadRequest, replay.StatusCode);
        using var other = new DemoHttp(rp.Origin, rp.Pin);
        using (var takeover = await other.Post("/api/registration/options", new { account = "alice" }, Token))
            Assert.Equal(HttpStatusCode.Forbidden, takeover.StatusCode);

        var signOptions = await first.Begin("authentication", "alice", Token);
        var assertion = await f.Client(rp.Origin).AuthenticateAsync(signOptions.ToJsonString(), Token);
        using (var wrongSession = await other.Post("/api/authentication/complete", Body(signOptions, assertion.ToJson()), Token))
            Assert.Equal(HttpStatusCode.BadRequest, wrongSession.StatusCode);
        await first.Complete("authentication", signOptions, assertion.ToJson(), Token); // Wrong session did not consume the rightful challenge.
        var expiring = await first.Begin("authentication", "alice", Token);
        var late = await f.Client(rp.Origin).AuthenticateAsync(expiring.ToJsonString(), Token);
        await Task.Delay(3100, Token);
        using (var expired = await first.Post("/api/authentication/complete", Body(expiring, late.ToJson()), Token))
            Assert.Equal(HttpStatusCode.BadRequest, expired.StatusCode);
        using (var noCsrf = await first.Http.PostAsync("/api/authentication/options", new StringContent("{}", System.Text.Encoding.UTF8, "application/json"), Token))
            Assert.Equal(HttpStatusCode.Forbidden, noCsrf.StatusCode);
        static object Body(JsonObject options, string json) => new { operationId = options["operationId"]!.GetValue<string>(), credential = JsonSerializer.Deserialize<JsonElement>(json) };
    }
}
