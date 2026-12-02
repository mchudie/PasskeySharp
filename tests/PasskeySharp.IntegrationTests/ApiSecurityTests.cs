using System.Net;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.Configuration;
using PasskeySharp.Api;

namespace PasskeySharp.IntegrationTests;

[Collection("Local API")]
public sealed class ApiSecurityTests
{
    private static CancellationToken Token => TestContext.Current.CancellationToken;

    [Fact]
    public async Task EveryKnownEndpointRequiresPairingAndNoBootstrapIsAvailable()
    {
        await using var f = await ApiFixture.Create();
        using var anonymous = f.NewClient(null); using var forged = f.NewClient(new string('A', 64));
        foreach (var path in new[] { "/v1/health", "/v1/capabilities", "/openapi/v1.json" })
        {
            Assert.Equal(HttpStatusCode.Unauthorized, (await anonymous.GetAsync(path, Token)).StatusCode);
            Assert.Equal(HttpStatusCode.Unauthorized, (await forged.GetAsync(path, Token)).StatusCode);
        }
        Assert.Equal(HttpStatusCode.NotFound, (await anonymous.PostAsJsonAsync("/v1/pairings", new { }, Token)).StatusCode);
        Assert.Equal(0, f.PromptCount);
    }

    [Theory]
    [InlineData("Origin", "null")]
    [InlineData("Origin", "https://evil.example.net")]
    [InlineData("Origin", "https://login.example.com")]
    [InlineData("Sec-Fetch-Site", "cross-site")]
    [InlineData("Host", "evil.example.net:5298")]
    public async Task HostAndBrowserContextAreRejectedEvenWithAValidToken(string header, string value)
    {
        await using var f = await ApiFixture.Create();
        using var request = new HttpRequestMessage(HttpMethod.Post, "/v1/vault/lock") { Content = JsonContent.Create(new { }) };
        request.Headers.TryAddWithoutValidation(header, value);
        var status = (await f.Client.SendAsync(request, Token)).StatusCode;
        Assert.True(status == HttpStatusCode.Forbidden || (header == "Host" && status == HttpStatusCode.BadRequest));
        Assert.True(f.Runtime.Vault.IsUnlocked); Assert.Equal(0, f.PromptCount);
    }

    [Fact]
    public async Task PlainHttpQueryTokensAndFormsAreRejected()
    {
        await using var f = await ApiFixture.Create();
        Assert.Equal(HttpStatusCode.Forbidden, (await f.Client.GetAsync("http://localhost:5298/v1/health", Token)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await f.Client.GetAsync("/v1/health?token=anything", Token)).StatusCode);
        using var form = new FormUrlEncodedContent(new Dictionary<string, string> { ["password"] = "not-accepted" });
        Assert.Equal(HttpStatusCode.UnsupportedMediaType, (await f.Client.PostAsync("/v1/vault/unlock", form, Token)).StatusCode);
        Assert.True(f.Runtime.Vault.IsUnlocked);
    }

    [Theory]
    [InlineData("privateKey")]
    [InlineData("flags")]
    [InlineData("counter")]
    [InlineData("clientDataHash")]
    [InlineData("userVerified")]
    [InlineData("origin")]
    [InlineData("vaultPath")]
    [InlineData("enableUnsafeTesting")]
    public async Task CallerCannotAddSecurityControlFields(string field)
    {
        await using var f = await ApiFixture.Create();
        var body = new JsonObject { ["options"] = JsonNode.Parse(new RelyingPartyFixture().CreationOptions().ToJson()), [field] = "untrusted" };
        Assert.Equal(HttpStatusCode.BadRequest, (await f.Client.PostAsJsonAsync("/v1/registrations", body, Token)).StatusCode);
        Assert.Equal(0, f.PromptCount);
    }

    [Fact]
    public async Task DuplicateSecurityFieldsCannotChangeTheAuthorizedRequest()
    {
        await using var f = await ApiFixture.Create();
        foreach (var json in new[] { "{\"options\":{},\"options\":{}}", "{\"options\":{\"challenge\":\"AQ\",\"rpId\":\"example.com\",\"rpId\":\"evil.net\"}}" })
        {
            using var body = new StringContent(json, Encoding.UTF8, "application/json");
            Assert.Equal(HttpStatusCode.BadRequest, (await f.Client.PostAsync("/v1/authentications", body, Token)).StatusCode);
        }
        Assert.Equal(0, f.PromptCount);
    }

    [Fact]
    public async Task ScopesAndExactRpLimitRequestsBeforeLocalInteraction()
    {
        await using var f = await ApiFixture.Create(scopes: ["authenticate"]);
        foreach (var path in new[] { "/v1/registrations", "/v1/credentials/query", "/v1/backups/export", "/v1/vault/lock" })
            Assert.Equal(HttpStatusCode.Forbidden, (await f.Client.PostAsJsonAsync(path, new { }, Token)).StatusCode);
        using var upload = new ByteArrayContent(new byte[165]);
        upload.Headers.ContentType = new System.Net.Http.Headers.MediaTypeHeaderValue("application/octet-stream");
        Assert.Equal(HttpStatusCode.Forbidden, (await f.Client.PostAsync("/v1/backups/import", upload, Token)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await f.Client.DeleteAsync("/v1/credentials/AQ", Token)).StatusCode);
        var other = new RelyingPartyFixture("evil.example.net", "https://evil.example.net").AssertionOptions().ToJson();
        using var content = new StringContent("{\"options\":" + other + "}", Encoding.UTF8, "application/json");
        Assert.Equal(HttpStatusCode.Forbidden, (await f.Client.PostAsync("/v1/authentications", content, Token)).StatusCode);
        Assert.Equal(0, f.PromptCount);
    }

    [Fact]
    public async Task OtherApplicationsCannotObserveClaimOrCancelAnOperation()
    {
        await using var f = await ApiFixture.Create();
        var second = f.Runtime.Pairings.Add("Other disposable app", "https://login.example.com", "example.com", ["authenticate"]);
        using var other = f.NewClient(second.Token);
        var receipt = await f.StartOperation("/v1/registrations", new RelyingPartyFixture().CreationOptions().ToJson());
        Assert.Equal("succeeded", (await f.Wait(receipt)).State);
        var path = $"/v1/operations/{receipt.OperationId}";
        Assert.Equal(HttpStatusCode.NotFound, (await other.GetAsync(path, Token)).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await other.DeleteAsync(path, Token)).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await other.PostAsJsonAsync(path + "/result", new { }, Token)).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await f.Client.PostAsJsonAsync(path + "/result", new { }, Token)).StatusCode);
        Assert.Equal(HttpStatusCode.Gone, (await f.Client.PostAsJsonAsync(path + "/result", new { }, Token)).StatusCode);
    }

    [Fact]
    public async Task OpenApiAndStatusContainCapabilitiesWithoutSecrets()
    {
        await using var f = await ApiFixture.Create();
        var document = await f.Client.GetStringAsync("/openapi/v1.json", Token);
        using var json = JsonDocument.Parse(document);
        Assert.True(json.RootElement.GetProperty("paths").TryGetProperty("/v1/authentications", out _));
        Assert.Equal("bearer", json.RootElement.GetProperty("components").GetProperty("securitySchemes").GetProperty("localPairing").GetProperty("scheme").GetString());
        var capabilities = await f.Client.GetStringAsync("/v1/capabilities", Token);
        Assert.Contains("fixed-zero", capabilities); Assert.Contains("local-vault-password", capabilities);
        Assert.DoesNotContain(new string(f.Password), document + capabilities); Assert.DoesNotContain(f.AccessToken, document + capabilities);
        Assert.DoesNotContain(f.DirectoryPath, document + capabilities);
    }

    [Theory]
    [InlineData("urls", "http://0.0.0.0:5298")]
    [InlineData("Kestrel:Endpoints:Public:Url", "https://0.0.0.0:5298")]
    [InlineData("HTTP_PORTS", "5298")]
    public void EndpointOverridesCannotExposeTheService(string key, string value)
    {
        var builder = WebApplication.CreateBuilder(new WebApplicationOptions { Args = [] });
        builder.Configuration.AddInMemoryCollection(new Dictionary<string, string?> { [key] = value });
        Assert.Throws<InvalidOperationException>(() => ApiApplication.ConfigureNetwork(builder, 5298));
    }

    [Fact]
    public async Task NonLoopbackPeerAndOversizedBodyAreRejected()
    {
        await using var f = await ApiFixture.Create();
        var response = await f.App.GetTestServer().SendAsync(context =>
        {
            context.Connection.RemoteIpAddress = IPAddress.Parse("192.0.2.10");
            context.Request.Scheme = "https"; context.Request.Host = new Microsoft.AspNetCore.Http.HostString("localhost", 5298);
            context.Request.Path = "/v1/health"; context.Request.Headers.Authorization = "Bearer " + f.AccessToken;
        }, Token);
        Assert.Equal(403, response.Response.StatusCode);
        using var large = new StringContent("{\"options\":{} ,\"padding\":\"" + new string('x', ApiApplication.MaximumJsonBytes) + "\"}", Encoding.UTF8, "application/json");
        Assert.Equal(HttpStatusCode.RequestEntityTooLarge, (await f.Client.PostAsync("/v1/registrations", large, Token)).StatusCode);
        Assert.Equal(0, f.PromptCount);
    }
}
