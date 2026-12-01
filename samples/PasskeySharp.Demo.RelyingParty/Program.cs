using System.Net;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Fido2NetLib;
using Fido2NetLib.Objects;
using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.RateLimiting;
using PasskeySharp.Demo.RelyingParty;

var builder = WebApplication.CreateBuilder(new WebApplicationOptions { Args = args, ContentRootPath = AppContext.BaseDirectory });
var databasePath = Path.GetFullPath(builder.Configuration["Database"] ?? Path.Combine(AppContext.BaseDirectory, "data", "demo-rp.db"));
Directory.CreateDirectory(Path.GetDirectoryName(databasePath)!);
var host = builder.Configuration["OriginHost"] ?? "localhost";
var rpId = builder.Configuration["RpId"] ?? host;
if (Uri.CheckHostName(host) != UriHostNameType.Dns || host.Contains(':') || host.Contains('/')) throw new InvalidOperationException("Use a DNS origin host.");
var port = builder.Configuration.GetValue("Port", 7263);
var lifetimeSeconds = builder.Configuration.GetValue("ChallengeSeconds", 120);
if (lifetimeSeconds is < 1 or > 300) throw new InvalidOperationException("ChallengeSeconds must be 1–300.");
var certificatePath = builder.Configuration["Certificate"];
// Windows Schannel cannot use ephemeral certificate keys. DefaultKeySet (without PersistKeySet) is released on disposal.
using var certificate = certificatePath is null ? null : X509CertificateLoader.LoadPkcs12FromFile(certificatePath, null,
    OperatingSystem.IsWindows() ? X509KeyStorageFlags.DefaultKeySet : X509KeyStorageFlags.EphemeralKeySet);
builder.WebHost.ConfigureKestrel(options =>
{
    options.Limits.MaxRequestBodySize = 131_072;
    options.Listen(IPAddress.Loopback, port, listen =>
    {
        if (certificate is null) listen.UseHttps(); else listen.UseHttps(certificate);
    });
});
builder.Services.AddDataProtection().SetApplicationName("PasskeySharp.Demo." + rpId)
    .UseEphemeralDataProtectionProvider(); // RP public keys persist; browser login/CSRF tickets intentionally do not survive a restart.
builder.Services.AddRateLimiter(options => options.AddFixedWindowLimiter("ceremony", limiter =>
{
    limiter.PermitLimit = 120;
    limiter.Window = TimeSpan.FromMinutes(1);
    limiter.QueueLimit = 0;
}));
builder.Services.AddAuthentication("Demo").AddCookie("Demo", options =>
{
    options.Cookie.Name = "__Host-PasskeySharpDemoAuth";
    options.Cookie.SecurePolicy = CookieSecurePolicy.Always;
    options.Cookie.SameSite = SameSiteMode.Strict;
    options.ExpireTimeSpan = TimeSpan.FromHours(1);
    options.SlidingExpiration = false;
    options.Events.OnRedirectToLogin = context => { context.Response.StatusCode = 401; return Task.CompletedTask; };
    options.Events.OnRedirectToAccessDenied = context => { context.Response.StatusCode = 403; return Task.CompletedTask; };
});
builder.Services.AddAuthorization();
builder.Services.AddProblemDetails();
builder.Services.AddAntiforgery(options =>
{
    options.HeaderName = "X-CSRF-TOKEN";
    options.Cookie.Name = "__Host-PasskeySharpDemoCsrf";
    options.Cookie.SecurePolicy = CookieSecurePolicy.Always;
    options.Cookie.SameSite = SameSiteMode.Strict;
});
var database = new RpDatabase(databasePath);
await using var app = builder.Build();
var origin = "";
Fido2? verifier = null;
const string sessionCookie = "__Host-PasskeySharpDemoSession";
app.UseExceptionHandler();
app.Use(async (context, next) =>
{
    context.Response.Headers.CacheControl = "no-store";
    context.Response.Headers["Content-Security-Policy"] = "default-src 'self'; script-src 'self'; style-src 'self'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'";
    if (origin.Length == 0) { context.Response.StatusCode = 503; return; }
    if (!context.Request.IsHttps || context.Request.Host.Value != new Uri(origin).Authority
        || (context.Request.Headers.Origin.Count > 0 && context.Request.Headers.Origin.ToString() != origin))
    { context.Response.StatusCode = 403; return; }
    try { await next(context); }
    catch (DemoException error) { await Results.Problem(statusCode: error.Status, title: error.Message).ExecuteAsync(context); }
    catch (AntiforgeryValidationException) { await Results.Problem(statusCode: 403, title: "Invalid antiforgery proof.").ExecuteAsync(context); }
    catch (Fido2VerificationException) { await Results.Problem(statusCode: 400, title: "WebAuthn verification failed.").ExecuteAsync(context); }
    catch (JsonException) { await Results.Problem(statusCode: 400, title: "Invalid JSON response.").ExecuteAsync(context); }
});
app.UseAuthentication();
app.UseAuthorization();
app.UseRateLimiter();
app.UseDefaultFiles();
app.UseStaticFiles();
app.MapGet("/api/session", (HttpContext context, IAntiforgery antiforgery) =>
{
    var token = context.Request.Cookies[sessionCookie];
    if (token is null || token.Length != 64 || !database.HasSession(RpDatabase.SessionHash(token)))
    {
        token = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
        database.NewSession(token);
        context.Response.Cookies.Append(sessionCookie, token, new CookieOptions { Secure = true, HttpOnly = true, SameSite = SameSiteMode.Strict, Path = "/", MaxAge = TimeSpan.FromHours(1) });
    }
    var csrf = antiforgery.GetAndStoreTokens(context).RequestToken!;
    return Results.Json(new { csrfToken = csrf, account = context.User.Identity?.IsAuthenticated == true ? context.User.Identity.Name : null, origin, rpId });
});
var ceremonies = app.MapGroup("/api").RequireRateLimiting("ceremony");
ceremonies.MapPost("/registration/options", async (HttpContext context, IAntiforgery antiforgery, AccountRequest body) =>
{
    var session = await RequireSession(context, antiforgery);
    var user = database.RegistrationUser(body.Account ?? "", session, context.User.FindFirstValue(ClaimTypes.NameIdentifier));
    var options = verifier!.RequestNewCredential(new RequestNewCredentialParams
    {
        User = user, ExcludeCredentials = database.Credentials(user.Id), AttestationPreference = AttestationConveyancePreference.None,
        AuthenticatorSelection = new AuthenticatorSelection { ResidentKey = ResidentKeyRequirement.Required, UserVerification = UserVerificationRequirement.Required }
    });
    var id = database.AddCeremony(session, "register", user.Id, options.ToJson(), TimeSpan.FromSeconds(lifetimeSeconds));
    return Results.Json(new { operationId = id, publicKey = JsonSerializer.Deserialize<JsonElement>(options.ToJson()) });
});
ceremonies.MapPost("/registration/complete", async (HttpContext context, IAntiforgery antiforgery, Completion body) =>
{
    var session = await RequireSession(context, antiforgery);
    ValidateCompletion(body);
    var ceremony = database.Consume(body.OperationId, session, "register");
    var options = JsonSerializer.Deserialize<CredentialCreateOptions>(ceremony.Options)!;
    var registered = await verifier!.MakeNewCredentialAsync(new MakeNewCredentialParams
    {
        OriginalOptions = options, AttestationResponse = body.Credential.Deserialize<AuthenticatorAttestationRawResponse>()!,
        IsCredentialIdUniqueToUserCallback = (candidate, _) => Task.FromResult(!database.CredentialExists(candidate.CredentialId))
    }, context.RequestAborted);
    database.Save(registered);
    await SignIn(context, registered.User.Id, registered.User.Name);
    return Results.Json(new { success = true, account = registered.User.Name, credentialId = registered.Id });
});
ceremonies.MapPost("/authentication/options", async (HttpContext context, IAntiforgery antiforgery, AccountRequest body) =>
{
    var session = await RequireSession(context, antiforgery);
    var user = string.IsNullOrEmpty(body.Account) ? null : database.FindUser(body.Account);
    if (!string.IsNullOrEmpty(body.Account) && user is null) throw new DemoException(400, "Account is not available.");
    var options = verifier!.GetAssertionOptions(new GetAssertionOptionsParams
    {
        AllowedCredentials = user is null ? [] : database.Credentials(user.Id),
        UserVerification = UserVerificationRequirement.Required
    });
    var id = database.AddCeremony(session, "authenticate", user?.Id, options.ToJson(), TimeSpan.FromSeconds(lifetimeSeconds));
    return Results.Json(new { operationId = id, publicKey = JsonSerializer.Deserialize<JsonElement>(options.ToJson()) });
});
ceremonies.MapPost("/authentication/complete", async (HttpContext context, IAntiforgery antiforgery, Completion body) =>
{
    var session = await RequireSession(context, antiforgery);
    ValidateCompletion(body);
    var ceremony = database.Consume(body.OperationId, session, "authenticate");
    var response = body.Credential.Deserialize<AuthenticatorAssertionRawResponse>()!;
    var credential = database.FindCredential(response.RawId) ?? throw new DemoException(400, "Credential is unavailable.");
    if (ceremony.UserId is not null && !ceremony.UserId.AsSpan().SequenceEqual(credential.UserId)) throw new DemoException(400, "Account mismatch.");
    var result = await verifier!.MakeAssertionAsync(new MakeAssertionParams
    {
        OriginalOptions = JsonSerializer.Deserialize<AssertionOptions>(ceremony.Options)!,
        AssertionResponse = response, StoredPublicKey = credential.PublicKey, StoredSignatureCounter = credential.Counter,
        IsUserHandleOwnerOfCredentialIdCallback = (check, _) => Task.FromResult(check.UserHandle.AsSpan().SequenceEqual(credential.UserId) && check.CredentialId.AsSpan().SequenceEqual(credential.Id))
    }, context.RequestAborted);
    if (AuthenticatorAssertionResponse.Parse(response).AuthenticatorData.IsBackupEligible != credential.BackupEligible)
        throw new DemoException(400, "Credential backup eligibility changed.");
    database.UpdateCounter(credential.Id, result.SignCount);
    await SignIn(context, credential.UserId, credential.Name);
    return Results.Json(new { success = true, account = credential.Name, credentialId = credential.Id });
});
app.MapGet("/api/me", (HttpContext context) => Results.Json(new { authenticated = true, account = context.User.Identity!.Name })).RequireAuthorization();
await app.StartAsync();
var address = app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.Single();
origin = new Uri("https://" + host + ":" + new Uri(address).Port).GetLeftPart(UriPartial.Authority);
verifier = new Fido2(new Fido2Configuration { RPID = rpId, RPName = "PasskeySharp local test RP", Origins = new HashSet<string> { origin } });
var readyFile = builder.Configuration["ReadyFile"];
if (readyFile is not null) await File.WriteAllTextAsync(readyFile, JsonSerializer.Serialize(new { origin, rpId, pid = Environment.ProcessId }));
if (builder.Configuration.GetValue("ShutdownOnStdin", false))
    _ = Task.Run(async () => { if (await Console.In.ReadLineAsync() is "stop" or null) await app.StopAsync(); });
await app.WaitForShutdownAsync();

async Task<string> RequireSession(HttpContext context, IAntiforgery antiforgery)
{
    if (!context.Request.HasJsonContentType()) throw new DemoException(415, "JSON is required.");
    await antiforgery.ValidateRequestAsync(context);
    var token = context.Request.Cookies[sessionCookie];
    if (token is null || token.Length != 64 || !database.HasSession(RpDatabase.SessionHash(token))) throw new DemoException(403, "Session is unavailable.");
    return RpDatabase.SessionHash(token);
}
static Task SignIn(HttpContext context, byte[] id, string name) => context.SignInAsync("Demo",
    new ClaimsPrincipal(new ClaimsIdentity(new[] { new Claim(ClaimTypes.NameIdentifier, Convert.ToBase64String(id)), new Claim(ClaimTypes.Name, name) }, "Demo")));
static void ValidateCompletion(Completion body)
{
    if (body.OperationId is null || body.OperationId.Length != 64 || body.OperationId.Any(c => !char.IsAsciiHexDigit(c))
        || body.Credential.ValueKind != JsonValueKind.Object) throw new DemoException(400, "Invalid completion.");
}
internal sealed record AccountRequest(string? Account);
internal sealed record Completion(string OperationId, JsonElement Credential);
