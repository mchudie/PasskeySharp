using PasskeySharp.Api;

if (args is ["--help"] or [])
{
    Console.WriteLine("PasskeySharp local API - EARLY PREVIEW, not production ready.");
    Console.WriteLine("init <new-service-directory>");
    Console.WriteLine("pair <service-directory> <application-name> <https-origin> <exact-rp-id> <comma-separated-scopes>");
    Console.WriteLine("revoke <service-directory> <application-id>");
    Console.WriteLine("serve <service-directory> [port=5298]");
    Console.WriteLine("Scopes: " + string.Join(", ", ApiScopes.All));
    Console.WriteLine("Pair/revoke CLI require the service to be stopped. backup.*, vault.*, pairings.revoke are vault-wide.");
    Console.WriteLine("Interactive terminal required. Passwords are masked locally. Pairing prints its token once; no HTTP token bootstrap exists.");
    return 0;
}
if (Console.IsInputRedirected || Console.IsOutputRedirected)
{
    Console.Error.WriteLine("An interactive local terminal is required; headless approval is not supported.");
    return 2;
}
using var lifetime = new CancellationTokenSource();
Console.CancelKeyPress += (_, e) => { e.Cancel = true; lifetime.Cancel(); };
var token = lifetime.Token;
try
{
    if (args is ["init", var directory])
    {
        char[]? password = null;
        char[]? repeated = null;
        try
        {
            password = await LocalTerminal.ReadSecretAsync("New vault password (12+ characters): ", token);
            if (password is null) return 1;
            repeated = await LocalTerminal.ReadSecretAsync("Repeat password: ", token);
            if (repeated is null || !LocalTerminal.Same(password, repeated)) return 1;
            await ApiRuntime.InitializeAsync(directory, password, token);
            Console.WriteLine("Encrypted service vault initialized. Pair applications before serving.");
        }
        finally { if (password is not null) Array.Clear(password); if (repeated is not null) Array.Clear(repeated); }
        return 0;
    }
    if (args is ["pair", var stateDirectory, var name, var origin, var rpId, var scopeList])
    {
        await using var runtime = await ApiRuntime.OpenAsync(stateDirectory, LocalTerminal.ApproveAsync, token);
        Console.Error.WriteLine("Requested scopes: " + System.Text.Json.JsonSerializer.Serialize(scopeList));
        Console.Error.WriteLine("backup.*, vault.*, pairings.revoke authorize whole-vault management, beyond the signing RP.");
        using var decision = await LocalTerminal.ApproveAsync(new("local-pairing", name, "pair", rpId, origin, "", true), token);
        if (!decision.Approved || decision.Password is null) return 1;
        await runtime.Vault.UnlockAsync(decision.Password, token);
        var pairing = runtime.Pairings.Add(name, origin, rpId, scopeList.Split(',', StringSplitOptions.TrimEntries));
        Console.WriteLine(System.Text.Json.JsonSerializer.Serialize(new { applicationId = pairing.Application.Record.Id, token = pairing.Token }, ApiJson.Options));
        return 0;
    }
    if (args is ["revoke", var revokeDirectory, var applicationId])
    {
        await using var runtime = await ApiRuntime.OpenAsync(revokeDirectory, LocalTerminal.ApproveAsync, token);
        using var decision = await LocalTerminal.ApproveAsync(new("local-revocation", "local operator", "revoke", "", "", "", true, CredentialId: applicationId), token);
        if (!decision.Approved || decision.Password is null) return 1;
        await runtime.Vault.UnlockAsync(decision.Password, token);
        if (!runtime.Pairings.Revoke(applicationId)) throw new InvalidOperationException("Pairing was not found.");
        Console.WriteLine("Pairing revoked."); return 0;
    }
    if (args.Length is 2 or 3 && args[0] == "serve")
    {
        var port = args.Length == 3 ? int.Parse(args[2], System.Globalization.CultureInfo.InvariantCulture) : ApiApplication.DefaultPort;
        await using var runtime = await ApiRuntime.OpenAsync(args[1], LocalTerminal.ApproveAsync, token);
        var builder = WebApplication.CreateBuilder(new WebApplicationOptions { Args = [], EnvironmentName = "Production" });
        ApiApplication.ConfigureNetwork(builder, port);
        await using var app = ApiApplication.Build(builder, runtime, port);
        Console.Error.WriteLine($"Serving https://localhost:{port}; vault starts locked. Requests require local authorization. Ctrl+C stops the service.");
        await app.RunAsync(token);
        return 0;
    }
    Console.Error.WriteLine("Invalid arguments; see --help."); return 2;
}
catch (OperationCanceledException) { Console.Error.WriteLine("Cancelled."); return 1; }
catch (Exception error)
{
    Console.Error.WriteLine(error is InvalidOperationException ? error.Message : $"Local command failed: {OperationQueue.ErrorCode(error)}");
    return 1;
}
