using System.Diagnostics;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Nodes;
using Fido2NetLib;
using Microsoft.Extensions.DependencyInjection;
using PasskeySharp.Api;
using PasskeySharp.WebAuthn;
using RpVerification = Fido2NetLib.Objects.UserVerificationRequirement;

namespace PasskeySharp.IntegrationTests;

[Collection("Local API")]
public sealed class ApiLifecycleTests
{
    private static CancellationToken Token => TestContext.Current.CancellationToken;

    [Theory]
    [InlineData(-7)]
    [InlineData(-257)]
    [InlineData(-8)]
    public async Task HttpCeremoniesAreVerifiedByAnIndependentRp(int algorithm)
    {
        await using var f = await ApiFixture.Create();
        var rp = new RelyingPartyFixture();
        var node = JsonNode.Parse(rp.CreationOptions(RpVerification.Required).ToJson())!;
        node["pubKeyCredParams"] = new JsonArray(new JsonObject { ["type"] = "public-key", ["alg"] = algorithm });
        var options = JsonSerializer.Deserialize<CredentialCreateOptions>(node.ToJsonString())!;
        var response = await f.Run("/v1/registrations", options.ToJson());
        var credential = await rp.VerifyRegistration(options, response);
        foreach (var id in new byte[]?[] { credential.Id, null })
        {
            var request = rp.AssertionOptions(id, RpVerification.Required);
            await rp.VerifyAssertion(request, await f.Run("/v1/authentications", request.ToJson()), credential);
        }
        Assert.DoesNotContain(new string(f.Password), string.Join('\n', f.Logs.Messages));
        Assert.DoesNotContain(f.AccessToken, string.Join('\n', f.Logs.Messages));
    }

    [Fact]
    public async Task WrongPasswordAndLocalRefusalDoNotSaveCredentials()
    {
        await using var f = await ApiFixture.Create();
        f.Approval = (_, _) => ValueTask.FromResult(new LocalApproval(true, "wrong-disposable-password".ToCharArray()));
        var first = await f.StartOperation("/v1/registrations", new RelyingPartyFixture().CreationOptions(RpVerification.Required).ToJson());
        Assert.Equal("failed", (await f.Wait(first)).State);
        Assert.Empty(await f.Runtime.Vault.FindAsync("example.com", Token));
        f.Approval = (_, _) => ValueTask.FromResult(new LocalApproval(false));
        var second = await f.StartOperation("/v1/registrations", new RelyingPartyFixture().CreationOptions().ToJson());
        Assert.Equal("not_allowed", (await f.Wait(second)).Error);
        Assert.Empty(await f.Runtime.Vault.FindAsync("example.com", Token));
    }

    [Theory]
    [InlineData("cancel")]
    [InlineData("lock")]
    [InlineData("revoke")]
    public async Task InvalidationAfterActualPasswordProofCannotDeliverTheSignature(string change)
    {
        await using var f = await ApiFixture.Create();
        var rp = new RelyingPartyFixture(); var options = rp.CreationOptions(RpVerification.Required);
        var credential = await rp.VerifyRegistration(options, await f.Run("/v1/registrations", options.ToJson()));
        var owner = f.Runtime.Pairings.Authenticate(f.AccessToken)!;
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        using var release = new ManualResetEventSlim();
        f.Logs.OnEvent = id =>
        {
            if (id.Id != 1002) return;
            entered.TrySetResult();
            if (!release.Wait(TimeSpan.FromSeconds(10), Token)) throw new TimeoutException("Authorization observation was not released.");
        };
        OperationReceipt receipt;
        try
        {
            receipt = await f.StartOperation("/v1/authentications", rp.AssertionOptions(credential.Id, RpVerification.Required).ToJson());
            await entered.Task.WaitAsync(TimeSpan.FromSeconds(10), Token);
            using var result = change switch
            {
                "cancel" => await f.Client.DeleteAsync($"/v1/operations/{receipt.OperationId}", Token),
                "lock" => await f.Client.PostAsJsonAsync("/v1/vault/lock", new { }, Token),
                _ => await f.Client.DeleteAsync($"/v1/pairings/{f.ApplicationId}", Token)
            };
            Assert.Equal(HttpStatusCode.NoContent, result.StatusCode);
            if (change == "lock") await f.Runtime.Vault.UnlockAsync(f.Password, Token); // Even a newer unlocked session must not rescue this approval.
        }
        finally { f.Logs.OnEvent = null; release.Set(); }
        using var response = await f.Client.PostAsJsonAsync($"/v1/operations/{receipt.OperationId}/result", new { }, Token);
        Assert.Equal(change == "revoke" ? HttpStatusCode.Unauthorized : HttpStatusCode.Conflict, response.StatusCode);
        var state = f.App.Services.GetRequiredService<OperationQueue>().Status(owner, receipt.OperationId);
        Assert.Contains(state.State, new[] { "cancelled", "expired" });
    }

    [Fact]
    public async Task RequestSnapshotCannotBeEditedAfterTheLocalPrompt()
    {
        await using var f = await ApiFixture.Create();
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        f.Approval = async (prompt, ct) => { entered.TrySetResult(); await release.Task.WaitAsync(ct); return await f.Approve(prompt, ct); };
        var rp = new RelyingPartyFixture(); var options = rp.CreationOptions();
        var json = JsonNode.Parse(options.ToJson())!;
        var receipt = await f.StartOperation("/v1/registrations", json.ToJsonString());
        try
        {
            await entered.Task.WaitAsync(TimeSpan.FromSeconds(5), Token);
            json["challenge"] = "AQ";
            using var attemptedEdit = new HttpRequestMessage(HttpMethod.Patch, $"/v1/operations/{receipt.OperationId}") { Content = JsonContent.Create(json) };
            Assert.Equal(HttpStatusCode.MethodNotAllowed, (await f.Client.SendAsync(attemptedEdit, Token)).StatusCode);
        }
        finally { release.TrySetResult(); }
        Assert.Equal("succeeded", (await f.Wait(receipt)).State);
        var response = await f.Client.PostAsJsonAsync($"/v1/operations/{receipt.OperationId}/result", new { }, Token);
        await rp.VerifyRegistration(options, await response.Content.ReadAsStringAsync(Token));
    }

    [Fact]
    public async Task RestartDiscardsPendingApprovalsButKeepsPairingAndCredentials()
    {
        await using var f = await ApiFixture.Create();
        var rp = new RelyingPartyFixture(); var options = rp.CreationOptions();
        var credential = await rp.VerifyRegistration(options, await f.Run("/v1/registrations", options.ToJson()));
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        f.Approval = async (_, ct) => { entered.TrySetResult(); await Task.Delay(Timeout.Infinite, ct); return new(false); };
        var pending = await f.StartOperation("/v1/authentications", rp.AssertionOptions(credential.Id).ToJson());
        await entered.Task.WaitAsync(TimeSpan.FromSeconds(5), Token);
        f.Approval = f.Approve;
        await f.Restart();
        Assert.False(f.Runtime.Vault.IsUnlocked);
        Assert.Equal(HttpStatusCode.NotFound, (await f.Client.GetAsync($"/v1/operations/{pending.OperationId}", Token)).StatusCode);
        await f.Run("/v1/vault/unlock");
        var request = rp.AssertionOptions(credential.Id);
        await rp.VerifyAssertion(request, await f.Run("/v1/authentications", request.ToJson()), credential);
    }

    [Fact]
    public async Task EncryptedHttpBackupRestoresTheOriginalCredentialAndRejectsDamage()
    {
        await using var source = await ApiFixture.Create();
        var rp = new RelyingPartyFixture(); var creation = rp.CreationOptions();
        var credential = await rp.VerifyRegistration(creation, await source.Run("/v1/registrations", creation.ToJson()));
        var exported = await source.StartOperation("/v1/backups/export");
        Assert.Equal("succeeded", (await source.Wait(exported)).State);
        using var download = await source.Client.PostAsJsonAsync($"/v1/operations/{exported.OperationId}/result", new { }, Token);
        Assert.Equal(HttpStatusCode.OK, download.StatusCode);
        Assert.Equal("recorded", download.Headers.GetValues("PasskeySharp-Backup-State").Single());
        var backup = await download.Content.ReadAsByteArrayAsync(Token);
        Assert.Equal("PKSB", System.Text.Encoding.ASCII.GetString(backup, 0, 4));
        Assert.Single(Directory.GetFiles(Path.Combine(source.DirectoryPath, "backups"), "*.pskb"));
        await using var target = await ApiFixture.Create();
        async Task<OperationStatus> Import(byte[] data)
        {
            using var content = new ByteArrayContent(data); content.Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");
            using var response = await target.Client.PostAsync("/v1/backups/import", content, Token);
            Assert.Equal(HttpStatusCode.Accepted, response.StatusCode);
            return await target.Wait((await response.Content.ReadFromJsonAsync<OperationReceipt>(cancellationToken: Token))!);
        }
        var damaged = (byte[])backup.Clone(); damaged[^1] ^= 1;
        Assert.Equal("failed", (await Import(damaged)).State);
        Assert.Empty(await target.Runtime.Vault.FindAsync("example.com", Token));
        Assert.Equal("succeeded", (await Import(backup)).State);
        var request = rp.AssertionOptions(credential.Id, RpVerification.Required);
        await rp.VerifyAssertion(request, await target.Run("/v1/authentications", request.ToJson()), credential);
        Assert.True((await target.Runtime.Vault.FindAsync("example.com", Token)).Single().BackupState);
        var logs = string.Join('\n', source.Logs.Messages.Concat(target.Logs.Messages));
        Assert.DoesNotContain(new string(source.Password), logs); Assert.DoesNotContain(new string(source.BackupPassword), logs);
    }

    [Fact]
    public async Task UnclaimedResultsAreInvalidatedByLockAndSelfRevocationPersists()
    {
        await using var f = await ApiFixture.Create();
        var receipt = await f.StartOperation("/v1/registrations", new RelyingPartyFixture().CreationOptions().ToJson());
        Assert.Equal("succeeded", (await f.Wait(receipt)).State);
        Assert.Equal(HttpStatusCode.NoContent, (await f.Client.PostAsJsonAsync("/v1/vault/lock", new { }, Token)).StatusCode);
        Assert.Equal(HttpStatusCode.Conflict, (await f.Client.PostAsJsonAsync($"/v1/operations/{receipt.OperationId}/result", new { }, Token)).StatusCode);
        Assert.Equal(HttpStatusCode.NoContent, (await f.Client.DeleteAsync($"/v1/pairings/{f.ApplicationId}", Token)).StatusCode);
        await f.Restart();
        Assert.Equal(HttpStatusCode.Unauthorized, (await f.Client.GetAsync("/v1/health", Token)).StatusCode);
    }

    [Fact]
    public async Task ProductExecutableRefusesHeadlessApproval()
    {
        await using var f = await ApiFixture.Create();
        var start = new ProcessStartInfo("dotnet") { UseShellExecute = false, CreateNoWindow = true, RedirectStandardInput = true, RedirectStandardError = true, RedirectStandardOutput = true };
        start.ArgumentList.Add(typeof(ApiRuntime).Assembly.Location); start.ArgumentList.Add("serve"); start.ArgumentList.Add(f.DirectoryPath);
        using var process = Process.Start(start)!;
        try
        {
            process.StandardInput.Close();
            await process.WaitForExitAsync(Token).WaitAsync(TimeSpan.FromSeconds(10), Token);
            Assert.Equal(2, process.ExitCode);
            Assert.Contains("interactive local terminal", await process.StandardError.ReadToEndAsync(Token));
        }
        finally { if (!process.HasExited) { process.Kill(entireProcessTree: true); await process.WaitForExitAsync(CancellationToken.None); } }
    }

    [Fact]
    public async Task PendingWorkIsBoundedAndConcurrentLocksCancelTheQueue()
    {
        await using var f = await ApiFixture.Create();
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        f.Approval = async (_, ct) => { entered.TrySetResult(); await Task.Delay(Timeout.Infinite, ct); return new(false); };
        var options = new RelyingPartyFixture().CreationOptions().ToJson();
        var receipts = new List<OperationReceipt> { await f.StartOperation("/v1/registrations", options) };
        await entered.Task.WaitAsync(TimeSpan.FromSeconds(5), Token);
        for (var i = 0; i < 3; i++) receipts.Add(await f.StartOperation("/v1/registrations", options));
        using var excess = await f.Client.PostAsJsonAsync("/v1/registrations", new { options = JsonSerializer.Deserialize<JsonElement>(options) }, Token);
        Assert.Equal(HttpStatusCode.TooManyRequests, excess.StatusCode);
        var locks = await Task.WhenAll(f.Client.PostAsJsonAsync("/v1/vault/lock", new { }, Token), f.Client.PostAsJsonAsync("/v1/vault/lock", new { }, Token));
        foreach (var response in locks) { Assert.Equal(HttpStatusCode.NoContent, response.StatusCode); response.Dispose(); }
        Assert.False(f.Runtime.Vault.IsUnlocked);
        foreach (var receipt in receipts) Assert.Equal("cancelled", (await f.Wait(receipt)).State);
        Assert.Equal(1, f.PromptCount);
    }

    [Fact]
    public async Task RpDeadlineExpiresWithoutProducingARegistration()
    {
        await using var f = await ApiFixture.Create();
        var options = JsonNode.Parse(new RelyingPartyFixture().CreationOptions().ToJson())!; options["timeout"] = 1;
        f.Approval = async (_, ct) => { await Task.Delay(Timeout.Infinite, ct); return new(false); };
        var receipt = await f.StartOperation("/v1/registrations", options.ToJsonString());
        Assert.Contains((await f.Wait(receipt)).State, new[] { "cancelled", "expired" });
        Assert.Empty(await f.Runtime.Vault.FindAsync("example.com", Token));
        Assert.Equal(HttpStatusCode.Conflict, (await f.Client.PostAsJsonAsync($"/v1/operations/{receipt.OperationId}/result", new { }, Token)).StatusCode);
    }

    [Fact]
    public async Task CredentialListingAndDeletionStayInScopeAndRequireFreshPasswordProof()
    {
        await using var f = await ApiFixture.Create();
        using var registration = JsonDocument.Parse(await f.Run("/v1/registrations", new RelyingPartyFixture().CreationOptions().ToJson()));
        var ownId = registration.RootElement.GetProperty("id").GetString()!;
        var other = new RelyingPartyFixture("example.net", "https://login.example.net");
        var foreignClient = new PasskeyClient(f.Runtime.Vault, new FixedClientContextProvider("https://login.example.net"), new SimulatedUser(true));
        var foreign = await foreignClient.RegisterAsync(other.CreationOptions().ToJson(), Token);
        using var listing = JsonDocument.Parse(await f.Run("/v1/credentials/query"));
        Assert.Equal(ownId, Assert.Single(listing.RootElement.EnumerateArray()).GetProperty("id").GetString());
        async Task<(OperationReceipt Receipt, OperationStatus Status)> Delete(string id)
        {
            using var response = await f.Client.DeleteAsync("/v1/credentials/" + id, Token);
            Assert.Equal(HttpStatusCode.Accepted, response.StatusCode);
            var receipt = (await response.Content.ReadFromJsonAsync<OperationReceipt>(cancellationToken: Token))!;
            return (receipt, await f.Wait(receipt));
        }
        var outside = await Delete(foreign.Id);
        Assert.Equal("succeeded", outside.Status.State);
        using var outsideResponse = await f.Client.PostAsJsonAsync($"/v1/operations/{outside.Receipt.OperationId}/result", new { }, Token);
        Assert.False((await outsideResponse.Content.ReadFromJsonAsync<JsonElement>(cancellationToken: Token)).GetProperty("deleted").GetBoolean());
        Assert.Single(await f.Runtime.Vault.FindAsync("example.net", Token));
        f.Approval = (_, _) => ValueTask.FromResult(new LocalApproval(true, "incorrect-local-password".ToCharArray()));
        Assert.Equal("authentication_failed", (await Delete(ownId)).Status.Error);
        Assert.Single(await f.Runtime.Vault.FindAsync("example.com", Token));
        await Task.Delay(TimeSpan.FromMilliseconds(1100), Token); // The real vault's first failed-password backoff.
        f.Approval = f.Approve;
        var removed = await Delete(ownId);
        Assert.Equal("succeeded", removed.Status.State);
        Assert.Empty(await f.Runtime.Vault.FindAsync("example.com", Token));
        Assert.Single(await f.Runtime.Vault.FindAsync("example.net", Token));
    }
}
