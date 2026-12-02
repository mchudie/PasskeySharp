using System.Net;
using System.Net.Http.Json;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.TestHost;
using PasskeySharp.Api;
using PasskeySharp.Storage.Sqlite;

namespace PasskeySharp.IntegrationTests;

[Collection("Local API")]
public sealed class ApiFinalReviewTests
{
    private static CancellationToken Token => TestContext.Current.CancellationToken;

    [Fact]
    public async Task ExternalPasswordChangeInvalidatesAnUnclaimedResult()
    {
        await using var f = await ApiFixture.Create();
        var receipt = await f.StartOperation("/v1/registrations", new RelyingPartyFixture().CreationOptions().ToJson());
        Assert.Equal("succeeded", (await f.Wait(receipt)).State);
        var replacement = "different-disposable-password".ToCharArray();
        try
        {
            await using var external = await SqliteCredentialStore.OpenAsync(Path.Combine(f.DirectoryPath, "vault.db"), cancellationToken: Token);
            await external.UnlockAsync(f.Password, Token);
            await external.ChangePasswordAsync(f.Password, replacement, Token);
            using var response = await f.Client.PostAsJsonAsync($"/v1/operations/{receipt.OperationId}/result", new { }, Token);
            Assert.Equal(HttpStatusCode.Conflict, response.StatusCode);
            Assert.DoesNotContain("clientDataJSON", await response.Content.ReadAsStringAsync(Token));
        }
        finally { Array.Clear(replacement); }
    }

    [Fact]
    public async Task CancelledLocalInteractionFinishesBeforeTheNextPromptStarts()
    {
        await using var f = await ApiFixture.Create();
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var calls = 0;
        f.Approval = async (prompt, ct) =>
        {
            if (Interlocked.Increment(ref calls) == 1)
            {
                entered.TrySetResult();
                await release.Task; // Deliberately slow cancellation cleanup, not a product approval mode.
                return await f.Approve(prompt, CancellationToken.None);
            }
            return await f.Approve(prompt, ct);
        };
        try
        {
            var first = await f.StartOperation("/v1/registrations", new RelyingPartyFixture().CreationOptions().ToJson());
            await entered.Task.WaitAsync(TimeSpan.FromSeconds(5), Token);
            var second = await f.StartOperation("/v1/registrations", new RelyingPartyFixture().CreationOptions().ToJson());
            Assert.Equal(HttpStatusCode.NoContent, (await f.Client.DeleteAsync($"/v1/operations/{first.OperationId}", Token)).StatusCode);
            await Task.Delay(150, Token);
            Assert.Equal(1, Volatile.Read(ref calls));
            release.TrySetResult();
            Assert.Equal("succeeded", (await f.Wait(second)).State);
        }
        finally { release.TrySetResult(); }
    }

    [Theory]
    [InlineData("/v1/backups/import", "application/octet-stream")]
    [InlineData("/v1/registrations", "application/json")]
    public async Task RevocationInterruptsRequestBodyReception(string path, string contentType)
    {
        await using var f = await ApiFixture.Create();
        using var body = new WaitingBody();
        var request = f.App.GetTestServer().SendAsync(context =>
        {
            context.Connection.RemoteIpAddress = IPAddress.Loopback;
            context.Request.Method = "POST"; context.Request.Scheme = "https"; context.Request.Host = new HostString("localhost", 5298);
            context.Request.Path = path; context.Request.ContentType = contentType;
            context.Request.Headers.Authorization = "Bearer " + f.AccessToken;
            context.Request.Body = body;
        }, Token);
        try
        {
            await body.Entered.Task.WaitAsync(TimeSpan.FromSeconds(5), Token);
            Assert.True(f.Runtime.Pairings.Revoke(f.ApplicationId));
            var response = await request.WaitAsync(TimeSpan.FromSeconds(5), Token);
            Assert.Equal(409, response.Response.StatusCode);
            Assert.Empty(Directory.GetFiles(Path.Combine(f.DirectoryPath, "uploads")));
            Assert.Equal(0, f.PromptCount);
        }
        finally { body.Release.TrySetResult(); await request; }
    }

    [Fact]
    public async Task ConcurrentClaimsDeliverTheResultOnlyOnce()
    {
        await using var f = await ApiFixture.Create();
        var receipt = await f.StartOperation("/v1/registrations", new RelyingPartyFixture().CreationOptions().ToJson());
        Assert.Equal("succeeded", (await f.Wait(receipt)).State);
        var path = $"/v1/operations/{receipt.OperationId}/result";
        var responses = await Task.WhenAll(f.Client.PostAsJsonAsync(path, new { }, Token), f.Client.PostAsJsonAsync(path, new { }, Token));
        try { Assert.Equal(new[] { HttpStatusCode.OK, HttpStatusCode.Gone }, responses.Select(r => r.StatusCode).Order().ToArray()); }
        finally { foreach (var response in responses) response.Dispose(); }
    }

    private sealed class WaitingBody : Stream
    {
        internal TaskCompletionSource Entered { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal TaskCompletionSource Release { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        { Entered.TrySetResult(); await Release.Task.WaitAsync(cancellationToken); return 0; }
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override void Flush() => throw new NotSupportedException();
        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }
}
