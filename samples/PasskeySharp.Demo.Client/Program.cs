using System.Runtime.InteropServices;
using System.Security.Cryptography;
using PasskeySharp.Core;
using PasskeySharp.Demo.Client;
using PasskeySharp.SdkExample;
using PasskeySharp.Storage.Sqlite;
using PasskeySharp.WebAuthn;

if (args is ["--help"])
{
    Console.WriteLine("init <vault-file> | respond <vault-file> <trusted-https-origin> | change-password <vault-file>");
    Console.WriteLine("export <vault-file> <backup-file> | import <vault-file> <backup-file> | upgrade <vault-file> | forget-backups <vault-file>");
    Console.WriteLine("Interactive only. Passwords are local, masked, and never accepted in command-line arguments.");
    Console.WriteLine("respond: register/authenticate, paste options, confirm and verify locally, then paste response into the RP page.");
    return 0;
}
if (Console.IsInputRedirected || args.Length < 2 || args[0] is not ("init" or "respond" or "change-password" or "export" or "import" or "upgrade" or "forget-backups"))
{
    Console.Error.WriteLine("Use an interactive terminal; see --help.");
    return 2;
}
using var lifetime = new CancellationTokenSource();
Console.CancelKeyPress += (_, e) => { e.Cancel = true; lifetime.Cancel(); };
var token = lifetime.Token;
char[]? password = null;
try
{
    password = await SecretConsole.ReadAsync(args[0] == "init" ? "New vault password (12+ characters): " : "Unlock password: ", token);
    if (password is null) return 1;
    if (args[0] == "init")
    {
        var confirm = await SecretConsole.ReadAsync("Repeat password: ", token);
        try
        {
            if (confirm is null || !CryptographicOperations.FixedTimeEquals(MemoryMarshal.AsBytes(password.AsSpan()), MemoryMarshal.AsBytes(confirm.AsSpan())))
                throw new InvalidOperationException("Passwords do not match.");
            await using var created = await SqliteCredentialStore.CreateAsync(args[1], password, cancellationToken: token);
            Console.WriteLine("Encrypted vault created.");
        }
        finally { if (confirm is not null) Array.Clear(confirm); }
        return 0;
    }
    await using var vault = await SqliteCredentialStore.OpenAsync(args[1], cancellationToken: token);
    await vault.UnlockAsync(password, token);
    if (args[0] is "upgrade" or "forget-backups" or "export" or "import")
    {
        if (args[0] is "export" or "import" && args.Length != 3) throw new ArgumentException("A backup file path is required.");
        using var confirmationInput = new CancellableConsoleReader();
        Console.Error.WriteLine(args[0] switch
        {
            "upgrade" => "Upgrade this vault to v2? Older SDKs will no longer open it; keep a closed-vault file-system backup first.",
            "forget-backups" => "Mark backups unavailable? This does not delete or revoke any external copy.",
            "export" => "Export encrypted private credentials to " + System.Text.Json.JsonSerializer.Serialize(args[2]) + "?",
            _ => "Import encrypted private credentials from " + System.Text.Json.JsonSerializer.Serialize(args[2]) + "? Conflicting credentials will be rejected."
        });
        Console.Error.WriteLine("Type yes to authorize:");
        if (await confirmationInput.ReadLineAsync(token) != "yes") return 1;
        if (args[0] == "upgrade") { await vault.UpgradeAsync(password, token); Console.WriteLine("Vault format upgraded."); return 0; }
        if (args[0] == "forget-backups") { await vault.MarkBackupsUnavailableAsync(password, token); Console.WriteLine("Backup state updated."); return 0; }
        var backupPassword = await SecretConsole.ReadAsync("Backup password (local only): ", token);
        try
        {
            if (backupPassword is null) return 1;
            if (args[0] == "export")
            {
                var confirm = await SecretConsole.ReadAsync("Repeat backup password: ", token);
                try
                {
                    if (confirm is null || !CryptographicOperations.FixedTimeEquals(MemoryMarshal.AsBytes(backupPassword.AsSpan()), MemoryMarshal.AsBytes(confirm.AsSpan())))
                        throw new InvalidOperationException("Passwords do not match.");
                }
                finally { if (confirm is not null) Array.Clear(confirm); }
                var count = await vault.ExportBackupAsync(args[2], password, backupPassword, token);
                Console.WriteLine($"Exported {count} credentials.");
            }
            else
            {
                var result = await vault.ImportBackupAsync(args[2], password, backupPassword, token);
                Console.WriteLine($"Imported {result.Imported}; already present {result.AlreadyPresent}.");
            }
        }
        finally { if (backupPassword is not null) Array.Clear(backupPassword); }
        return 0;
    }
    if (args[0] == "change-password")
    {
        var next = await SecretConsole.ReadAsync("New password: ", token);
        var confirm = await SecretConsole.ReadAsync("Repeat new password: ", token);
        try
        {
            if (next is null || confirm is null || !CryptographicOperations.FixedTimeEquals(MemoryMarshal.AsBytes(next.AsSpan()), MemoryMarshal.AsBytes(confirm.AsSpan())))
                throw new InvalidOperationException("Passwords do not match.");
            await vault.ChangePasswordAsync(password, next, token);
            Console.WriteLine("Password changed; previous sessions invalidated.");
        }
        finally { if (next is not null) Array.Clear(next); if (confirm is not null) Array.Clear(confirm); }
        return 0;
    }
    Array.Clear(password);
    password = null;
    if (args.Length != 3) throw new ArgumentException("respond requires a trusted origin.");
    using var input = new CancellableConsoleReader();
    var interaction = new VaultUserInteraction(vault, new ConsoleConsent(input, Console.Error, verificationHandledSeparately: true),
        (_, ct) => SecretConsole.ReadAsync("Verify identity with the vault password (local only): ", ct));
    var client = new PasskeyClient(vault, new FixedClientContextProvider(args[2]), interaction);
    while (!token.IsCancellationRequested)
    {
        Console.Error.WriteLine("register / authenticate / lock / unlock / quit:");
        var command = await input.ReadLineAsync(token);
        if (command is null or "quit") break;
        try
        {
            if (command == "lock") { await vault.LockAsync(token); Console.Error.WriteLine("Locked."); continue; }
            if (command == "unlock")
            {
                var secret = await SecretConsole.ReadAsync("Unlock password: ", token);
                try { if (secret is not null) await vault.UnlockAsync(secret, token); } finally { if (secret is not null) Array.Clear(secret); }
                continue;
            }
            if (command is not ("register" or "authenticate")) continue;
            Console.Error.WriteLine("Paste the site's single-line options JSON:");
            var json = await input.ReadLineAsync(token);
            if (json is null) break;
            var response = command == "register" ? (await client.RegisterAsync(json, token)).ToJson() : (await client.AuthenticateAsync(json, token)).ToJson();
            Console.WriteLine(response);
        }
        catch (PasskeyException error) { Console.Error.WriteLine($"{error.Error}: {error.Message}"); }
        catch (VaultException error) { Console.Error.WriteLine($"{error.Error}: {error.Message}"); }
        catch (OperationCanceledException) when (!token.IsCancellationRequested) { Console.Error.WriteLine("Operation cancelled, expired, or vault locked."); }
    }
    return 0;
}
catch (Microsoft.Data.Sqlite.SqliteException error)
{
    Console.Error.WriteLine($"SQLite storage operation failed ({error.SqliteErrorCode}/{error.SqliteExtendedErrorCode}).");
    return 1;
}
catch (Exception error) when (error is VaultException or IOException or ArgumentException or InvalidOperationException or OperationCanceledException)
{
    Console.Error.WriteLine(error.Message);
    return 1;
}
finally { if (password is not null) Array.Clear(password); }
