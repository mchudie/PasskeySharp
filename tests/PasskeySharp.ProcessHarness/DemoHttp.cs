using System.Net;
using System.Net.Http.Json;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace PasskeySharp.TestSupport;

// Test-only loopback transport. TLS accepts only the exact test certificate, never arbitrary server certificates.
internal sealed class DemoHttp : IDisposable
{
    internal HttpClient Http { get; }
    internal DemoHttp(string origin, string certificateSha256)
    {
        var endpoint = new Uri(origin);
        var handler = new SocketsHttpHandler
        {
            UseCookies = true, CookieContainer = new CookieContainer(), AllowAutoRedirect = false, UseProxy = false,
            ConnectCallback = async (_, ct) =>
            {
                var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
                try { await socket.ConnectAsync(IPAddress.Loopback, endpoint.Port, ct); return new NetworkStream(socket, ownsSocket: true); }
                catch { socket.Dispose(); throw; }
            },
            SslOptions = new SslClientAuthenticationOptions
            {
                RemoteCertificateValidationCallback = (_, certificate, _, errors) => certificate is not null
                    && errors is SslPolicyErrors.None or SslPolicyErrors.RemoteCertificateChainErrors
                    && Convert.ToHexString(SHA256.HashData(certificate.GetRawCertData())) == certificateSha256
            }
        };
        Http = new HttpClient(handler) { BaseAddress = endpoint, Timeout = TimeSpan.FromSeconds(15) };
    }
    internal async Task<string> Csrf(CancellationToken token)
    {
        using var response = await Http.GetAsync("/api/session", token);
        response.EnsureSuccessStatusCode();
        var json = await response.Content.ReadFromJsonAsync<JsonElement>(token);
        return json.GetProperty("csrfToken").GetString()!;
    }
    internal async Task<HttpResponseMessage> Post(string path, object body, CancellationToken token)
    {
        var csrf = await Csrf(token);
        using var request = new HttpRequestMessage(HttpMethod.Post, path) { Content = JsonContent.Create(body) };
        request.Headers.Add("X-CSRF-TOKEN", csrf);
        return await Http.SendAsync(request, token);
    }
    internal async Task<JsonObject> Begin(string kind, string? account, CancellationToken token)
    {
        using var response = await Post("/api/" + kind + "/options", new { account }, token);
        response.EnsureSuccessStatusCode();
        return (await response.Content.ReadFromJsonAsync<JsonObject>(token))!;
    }
    internal async Task<JsonElement> Complete(string kind, JsonObject options, string responseJson, CancellationToken token)
    {
        using var response = await Post("/api/" + kind + "/complete",
            new { operationId = options["operationId"]!.GetValue<string>(), credential = JsonSerializer.Deserialize<JsonElement>(responseJson) }, token);
        response.EnsureSuccessStatusCode();
        return await response.Content.ReadFromJsonAsync<JsonElement>(token);
    }
    public void Dispose() => Http.Dispose();
}
