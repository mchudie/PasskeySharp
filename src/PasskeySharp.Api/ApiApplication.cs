using System.Buffers.Text;
using System.Net;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text.Json;
using System.Threading.RateLimiting;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.OpenApi;
using PasskeySharp.Core;
using PasskeySharp.Storage.Sqlite;

namespace PasskeySharp.Api;

internal static class ApiApplication
{
    internal const int DefaultPort = 5298;
    internal const int MaximumJsonBytes = 131_072;

    internal static void ConfigureNetwork(WebApplicationBuilder builder, int port)
    {
        if (port is < 1024 or > 65535) throw new InvalidOperationException("Choose a local port from 1024 to 65535.");
        if (builder.Configuration.GetSection("Kestrel:Endpoints").Exists() || !string.IsNullOrEmpty(builder.Configuration["urls"])
            || !string.IsNullOrEmpty(builder.Configuration["HTTP_PORTS"]) || !string.IsNullOrEmpty(builder.Configuration["HTTPS_PORTS"]))
            throw new InvalidOperationException("Endpoint overrides are not supported; use the serve command's port argument.");
        builder.WebHost.ConfigureKestrel(options =>
        {
            options.AddServerHeader = false;
            options.Limits.MaxRequestBodySize = ServiceFiles.MaximumBackupBytes;
            options.Limits.MaxConcurrentConnections = 32;
            options.ListenLocalhost(port, listener => listener.UseHttps());
        });
    }

    internal static WebApplication Build(WebApplicationBuilder builder, ApiRuntime runtime, int port)
    {
        builder.Logging.AddFilter("Microsoft.AspNetCore", LogLevel.Warning);
        builder.Services.AddSingleton(runtime);
        builder.Services.AddSingleton<OperationQueue>();
        builder.Services.AddHostedService(provider => provider.GetRequiredService<OperationQueue>());
        builder.Services.AddAuthentication(PairingAuthentication.SchemeName)
            .AddScheme<AuthenticationSchemeOptions, PairingAuthentication>(PairingAuthentication.SchemeName, _ => { });
        builder.Services.AddAuthorization();
        builder.Services.AddProblemDetails();
        builder.Services.ConfigureHttpJsonOptions(options =>
        {
            options.SerializerOptions.PropertyNameCaseInsensitive = false;
            options.SerializerOptions.UnmappedMemberHandling = System.Text.Json.Serialization.JsonUnmappedMemberHandling.Disallow;
            options.SerializerOptions.RespectRequiredConstructorParameters = true;
            options.SerializerOptions.MaxDepth = 20;
        });
        builder.Services.AddRateLimiter(options =>
        {
            options.RejectionStatusCode = 429;
            options.GlobalLimiter = PartitionedRateLimiter.Create<HttpContext, string>(context => RateLimitPartition.GetFixedWindowLimiter(
                context.User.FindFirstValue(ClaimTypes.NameIdentifier) ?? "anonymous", _ => new FixedWindowRateLimiterOptions
                { PermitLimit = 300, Window = TimeSpan.FromMinutes(1), QueueLimit = 0 }));
        });
        builder.Services.AddOpenApi(options => options.AddDocumentTransformer((document, _, _) =>
        {
            document.Info.Title = "PasskeySharp local API";
            document.Info.Version = "v1-preview";
            document.Info.Description = "Early preview. HTTPS loopback native clients only. All endpoints require a locally provisioned Bearer token. Local terminal consent/passwords remain outside HTTP.";
            document.Components ??= new OpenApiComponents();
            document.Components.SecuritySchemes ??= new Dictionary<string, IOpenApiSecurityScheme>();
            document.Components.SecuritySchemes["localPairing"] = new OpenApiSecurityScheme { Type = SecuritySchemeType.Http, Scheme = "bearer", Description = "Opaque token provisioned by the local pair command; never proof of UP or UV." };
            document.Security = [new OpenApiSecurityRequirement { [new OpenApiSecuritySchemeReference("localPairing", document)] = [] }];
            return Task.CompletedTask;
        }));
        var app = builder.Build();
        app.Use(async (context, next) =>
        {
            context.Response.Headers.CacheControl = "no-store";
            context.Response.Headers["X-Content-Type-Options"] = "nosniff";
            try
            {
                if (!context.Request.IsHttps || context.Connection.RemoteIpAddress is not { } peer || !IPAddress.IsLoopback(peer)
                    || !string.Equals(context.Request.Host.Value, $"localhost:{port}", StringComparison.OrdinalIgnoreCase)
                    || context.Request.Headers.ContainsKey("Origin") || context.Request.Headers.ContainsKey("Sec-Fetch-Site")
                    || context.Request.QueryString.HasValue)
                    throw new ApiFault(403, "request_context_denied");
                await next(context);
            }
            catch (OperationCanceledException) when (context.RequestAborted.IsCancellationRequested) { }
            catch (Exception error) when (!context.Response.HasStarted)
            {
                var status = error switch { ApiFault fault => fault.Status, JsonException or FormatException => 400, VaultException or OperationCanceledException => 409, _ => 500 };
                var code = error is JsonException or FormatException ? "invalid_json_or_identifier" : error is OperationCanceledException ? "operation_cancelled" : OperationQueue.ErrorCode(error);
                await Results.Problem(statusCode: status, title: code).ExecuteAsync(context);
            }
        });
        app.UseAuthentication();
        app.UseRateLimiter();
        app.UseAuthorization();
        app.MapOpenApi().RequireAuthorization();
        var api = app.MapGroup("/v1").RequireAuthorization();
        api.MapGet("/health", () => TypedResults.Ok(new { service = "PasskeySharp", preview = true })).WithSummary("Protected non-secret liveness check");
        api.MapGet("/capabilities", () => TypedResults.Ok(new
        {
            contract = "v1-preview", minimumDotNet = "net10.0", algorithms = new[] { PasskeyAlgorithms.Es256, PasskeyAlgorithms.Rs256, PasskeyAlgorithms.Ed25519 },
            attestationFormats = new[] { "none" }, attestationPreferences = new[] { "none", "direct" },
            discoverableCredentials = true, signatureCounter = "fixed-zero", backupEligible = true,
            backupState = "managed", userVerification = "local-vault-password", clientContext = "locally-paired-origin",
            browserProvider = false, ctap = false, originHeadersAccepted = false,
            scopes = ApiScopes.All, maxOperationSeconds = 120, maxBackupBytes = ServiceFiles.MaximumBackupBytes
        })).WithSummary("Actual implemented capabilities; never an authorization or UV result");

        foreach (var kind in new[] { "register", "authenticate" })
        {
            var selectedKind = kind;
            api.MapPost(kind == "register" ? "/registrations" : "/authentications", async (HttpContext context, OperationQueue queue) =>
            {
                var owner = PairingAuthentication.Application(context); owner.Require(selectedKind);
                var body = await ReadJson<CeremonyBody>(context.Request);
                if (body.Options.ValueKind != JsonValueKind.Object) throw new ApiFault(400, "invalid_options");
                var options = body.Options.TryGetProperty("publicKey", out var nested) ? nested : body.Options;
                if (options.ValueKind != JsonValueKind.Object) throw new ApiFault(400, "invalid_options");
                JsonElement rp;
                if (selectedKind == "register")
                {
                    if (!options.TryGetProperty("rp", out var entity) || entity.ValueKind != JsonValueKind.Object || !entity.TryGetProperty("id", out rp))
                        throw new ApiFault(400, "explicit_rp_id_required");
                }
                else if (!options.TryGetProperty("rpId", out rp)) throw new ApiFault(400, "explicit_rp_id_required");
                if (rp.ValueKind != JsonValueKind.String || rp.GetString() != owner.Record.RpId) throw new ApiFault(403, "rp_scope_denied");
                var receipt = queue.Start(owner, selectedKind, body.Options.GetRawText());
                return TypedResults.Accepted($"/v1/operations/{receipt.OperationId}", receipt);
            }).Accepts<CeremonyBody>("application/json").WithSummary($"Request local authorization to {kind}; explicit RP ID must match pairing");
        }

        api.MapGet("/operations/{id}", (HttpContext context, OperationQueue queue, string id)
            => TypedResults.Ok(queue.Status(PairingAuthentication.Application(context), id))).WithSummary("Read only your operation's non-secret status");
        api.MapDelete("/operations/{id}", (HttpContext context, OperationQueue queue, string id) =>
        { queue.Cancel(PairingAuthentication.Application(context), id); return TypedResults.NoContent(); }).WithSummary("Cancel your operation and discard any unclaimed result");
        api.MapPost("/operations/{id}/result", async (HttpContext context, OperationQueue queue, string id) =>
        {
            await ReadJson<EmptyBody>(context.Request);
            var result = await queue.TakeAsync(PairingAuthentication.Application(context), id, context.RequestAborted);
            if (result.BackupPath is null) return Results.Text(result.Json!, "application/json");
            context.Response.Headers["PasskeySharp-Backup-State"] = result.Warning ?? "recorded";
            return Results.File(result.BackupPath, "application/octet-stream", "passkeysharp-backup.pskb");
        }).Accepts<EmptyBody>("application/json").Produces(200, contentType: "application/json").Produces(200, contentType: "application/octet-stream")
            .WithSummary("Claim a result once; encrypted backups remain durably retained on the local host");

        api.MapPost("/credentials/query", async (HttpContext context, OperationQueue queue) =>
        {
            var owner = PairingAuthentication.Application(context); owner.Require("credentials.read"); await ReadJson<EmptyBody>(context.Request);
            var receipt = queue.Start(owner, "credentials.read"); return TypedResults.Accepted($"/v1/operations/{receipt.OperationId}", receipt);
        }).Accepts<EmptyBody>("application/json").WithSummary("Authorize metadata listing within the paired RP");
        api.MapDelete("/credentials/{id}", (HttpContext context, OperationQueue queue, string id) =>
        {
            var owner = PairingAuthentication.Application(context); owner.Require("credentials.delete");
            if (id.Length is < 2 or > 1364 || Base64Url.DecodeFromChars(id).Length is < 1 or > 1023) throw new ApiFault(400, "invalid_credential_id");
            var receipt = queue.Start(owner, "credentials.delete", id); return TypedResults.Accepted($"/v1/operations/{receipt.OperationId}", receipt);
        }).WithSummary("Authorize deleting a credential in the paired RP");
        api.MapPost("/backups/export", async (HttpContext context, OperationQueue queue) =>
        {
            var owner = PairingAuthentication.Application(context); owner.Require("backup.export"); await ReadJson<EmptyBody>(context.Request);
            var receipt = queue.Start(owner, "backup.export"); return TypedResults.Accepted($"/v1/operations/{receipt.OperationId}", receipt);
        }).Accepts<EmptyBody>("application/json").WithSummary("Authorize an encrypted backup of the entire vault; scope is vault-wide");
        api.MapPost("/backups/import", async (HttpContext context, OperationQueue queue) =>
        {
            var owner = PairingAuthentication.Application(context); owner.Require("backup.import");
            if (!string.Equals(context.Request.ContentType, "application/octet-stream", StringComparison.OrdinalIgnoreCase)) throw new ApiFault(415, "content_type_required");
            if (context.Request.ContentLength > ServiceFiles.MaximumBackupBytes) throw new ApiFault(413, "backup_too_large");
            using var reception = InputLifetime(context);
            var path = await runtime.SaveUploadAsync(context.Request.Body, reception.Token);
            try
            {
                string digest;
                await using (var encrypted = File.OpenRead(path))
                    digest = Convert.ToHexString(await SHA256.HashDataAsync(encrypted, reception.Token));
                var receipt = queue.Start(owner, "backup.import", digest, path);
                return TypedResults.Accepted($"/v1/operations/{receipt.OperationId}", receipt);
            }
            catch { File.Delete(path); throw; }
        }).Accepts<Stream>("application/octet-stream").WithSummary("Authorize atomic encrypted backup import; no file path or passwords over HTTP");
        api.MapPost("/vault/lock", async (HttpContext context, OperationQueue queue) =>
        {
            PairingAuthentication.Application(context).Require("vault.lock"); await ReadJson<EmptyBody>(context.Request);
            await queue.LockVaultAsync(); return TypedResults.NoContent();
        }).Accepts<EmptyBody>("application/json").WithSummary("Lock the vault and invalidate pending operations and unclaimed results");
        api.MapPost("/vault/unlock", async (HttpContext context, OperationQueue queue) =>
        {
            var owner = PairingAuthentication.Application(context); owner.Require("vault.unlock"); await ReadJson<EmptyBody>(context.Request);
            var receipt = queue.Start(owner, "vault.unlock"); return TypedResults.Accepted($"/v1/operations/{receipt.OperationId}", receipt);
        }).Accepts<EmptyBody>("application/json").WithSummary("Request local terminal unlock; password never enters HTTP");
        api.MapDelete("/pairings/{id}", (HttpContext context, string id) =>
        {
            var owner = PairingAuthentication.Application(context);
            if (owner.Record.Id != id) owner.Require("pairings.revoke");
            if (!runtime.Pairings.Revoke(id)) throw new ApiFault(404, "pairing_not_found");
            return TypedResults.NoContent();
        }).WithSummary("Revoke yourself, or another pairing with the explicit vault-wide revocation scope");
        return app;
    }

    private static async Task<T> ReadJson<T>(HttpRequest request)
    {
        using var reception = InputLifetime(request.HttpContext);
        if (!System.Net.Http.Headers.MediaTypeHeaderValue.TryParse(request.ContentType, out var type) || type.MediaType != "application/json"
            || (!string.IsNullOrEmpty(type.CharSet) && !string.Equals(type.CharSet, "utf-8", StringComparison.OrdinalIgnoreCase)))
            throw new ApiFault(415, "content_type_required");
        if (request.ContentLength > MaximumJsonBytes) throw new ApiFault(413, "request_too_large");
        using var output = new MemoryStream();
        var buffer = new byte[8192];
        while (true)
        {
            var read = await request.Body.ReadAsync(buffer, reception.Token);
            if (read == 0) break;
            if (output.Length + read > MaximumJsonBytes) throw new ApiFault(413, "request_too_large");
            output.Write(buffer, 0, read);
        }
        return ApiJson.Parse<T>(output.ToArray());
    }

    private static CancellationTokenSource InputLifetime(HttpContext context)
    {
        var source = CancellationTokenSource.CreateLinkedTokenSource(context.RequestAborted,
            PairingAuthentication.Application(context).Revoked,
            context.RequestServices.GetRequiredService<IHostApplicationLifetime>().ApplicationStopping);
        source.CancelAfter(TimeSpan.FromMinutes(2));
        return source;
    }
}
