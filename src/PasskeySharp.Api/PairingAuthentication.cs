using System.Security.Claims;
using System.Text.Encodings.Web;
using Microsoft.AspNetCore.Authentication;
using Microsoft.Extensions.Options;

namespace PasskeySharp.Api;

internal sealed class PairingAuthentication(IOptionsMonitor<AuthenticationSchemeOptions> options, ILoggerFactory logger,
    UrlEncoder encoder, ApiRuntime runtime) : AuthenticationHandler<AuthenticationSchemeOptions>(options, logger, encoder)
{
    internal const string SchemeName = "Pairing";
    private const string ApplicationKey = "PasskeySharp.Application";

    protected override Task<AuthenticateResult> HandleAuthenticateAsync()
    {
        var headers = Request.Headers.Authorization;
        if (headers.Count != 1) return Task.FromResult(AuthenticateResult.NoResult());
        var value = headers[0]!;
        if (!value.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase)) return Task.FromResult(AuthenticateResult.Fail("unauthorized"));
        var application = runtime.Pairings.Authenticate(value[7..]);
        if (application is null) return Task.FromResult(AuthenticateResult.Fail("unauthorized"));
        Context.Items[ApplicationKey] = application;
        var identity = new ClaimsIdentity([new Claim(ClaimTypes.NameIdentifier, application.Record.Id)], SchemeName);
        return Task.FromResult(AuthenticateResult.Success(new AuthenticationTicket(new ClaimsPrincipal(identity), SchemeName)));
    }

    internal static PairedApplication Application(HttpContext context)
    {
        var app = context.Items[ApplicationKey] as PairedApplication ?? throw new ApiFault(401, "unauthorized");
        if (app.Revoked.IsCancellationRequested) throw new ApiFault(401, "unauthorized");
        return app;
    }
}
