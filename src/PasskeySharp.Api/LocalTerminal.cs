using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text.Json;

namespace PasskeySharp.Api;

internal static class LocalTerminal
{
    internal static async ValueTask<LocalApproval> ApproveAsync(LocalPrompt prompt, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        Console.Error.WriteLine($"\nApplication: {JsonSerializer.Serialize(prompt.Application)}; operation: {prompt.Kind}; ID: {prompt.OperationId}");
        Console.Error.WriteLine($"RP: {JsonSerializer.Serialize(prompt.RpId)}; Origin: {JsonSerializer.Serialize(prompt.Origin)}");
        if (prompt.Kind.StartsWith("backup.", StringComparison.Ordinal)) Console.Error.WriteLine("This operation covers the ENTIRE vault, including other RPs.");
        if (prompt.RequestDigest.Length > 0) Console.Error.WriteLine($"Request digest: {prompt.RequestDigest}");
        if (prompt.CredentialId is not null) Console.Error.WriteLine($"Credential: {JsonSerializer.Serialize(prompt.CredentialId)}");
        if (prompt.Ceremony?.User is { } user) Console.Error.WriteLine($"Account: {JsonSerializer.Serialize(user.Name)}");
        string? selected = null;
        if (prompt.Ceremony?.Candidates is { Count: > 0 } candidates)
        {
            for (var i = 0; i < candidates.Count; i++) Console.Error.WriteLine($"{i + 1}: {JsonSerializer.Serialize(candidates[i].User.Name)}");
            if (candidates.Count == 1) selected = candidates[0].Id;
            else
            {
                var choice = await ReadLineAsync("Account number: ", token);
                if (!int.TryParse(choice, out var number) || number < 1 || number > candidates.Count) return new(false);
                selected = candidates[number - 1].Id;
            }
        }
        if (await ReadLineAsync("Type yes to authorize (Esc cancels): ", token) != "yes") return new(false);
        char[]? password = null; char[]? backup = null;
        try
        {
            if (prompt.NeedPassword)
            {
                password = await ReadSecretAsync("Vault password (local only): ", token);
                if (password is null) return new(false);
            }
            if (prompt.NeedBackupPassword)
            {
                backup = await ReadSecretAsync("Backup password (local only): ", token);
                if (backup is null) return new(false);
                if (prompt.ConfirmBackupPassword)
                {
                    var repeated = await ReadSecretAsync("Repeat backup password: ", token);
                    try { if (repeated is null || !Same(backup, repeated)) return new(false); }
                    finally { if (repeated is not null) Array.Clear(repeated); }
                }
            }
            var result = new LocalApproval(true, password, backup, selected); password = null; backup = null;
            return result;
        }
        finally { if (password is not null) Array.Clear(password); if (backup is not null) Array.Clear(backup); }
    }

    internal static bool Same(char[] first, char[] second)
        => CryptographicOperations.FixedTimeEquals(MemoryMarshal.AsBytes(first.AsSpan()), MemoryMarshal.AsBytes(second.AsSpan()));

    internal static async Task<string?> ReadLineAsync(string prompt, CancellationToken token)
    {
        var chars = await ReadAsync(prompt, secret: false, token);
        try { return chars is null ? null : new string(chars); }
        finally { if (chars is not null) Array.Clear(chars); }
    }
    internal static ValueTask<char[]?> ReadSecretAsync(string prompt, CancellationToken token) => ReadAsync(prompt, true, token);

    private static async ValueTask<char[]?> ReadAsync(string prompt, bool secret, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        // An approval typed for an expired prompt must not carry over as buffered input to the next one.
        while (Console.KeyAvailable) Console.ReadKey(intercept: true);
        Console.Error.Write(prompt);
        var buffer = new char[1024]; var length = 0;
        try
        {
            while (true)
            {
                token.ThrowIfCancellationRequested();
                if (!Console.KeyAvailable) { await Task.Delay(25, token); continue; }
                var key = Console.ReadKey(intercept: true);
                if (key.Key == ConsoleKey.Escape) { Console.Error.WriteLine(); return null; }
                if (key.Key == ConsoleKey.Enter) { Console.Error.WriteLine(); return buffer.AsSpan(0, length).ToArray(); }
                if (key.Key == ConsoleKey.Backspace)
                { if (length > 0) { buffer[--length] = '\0'; Console.Error.Write("\b \b"); } continue; }
                if (char.IsControl(key.KeyChar)) continue;
                if (length == buffer.Length) return null;
                buffer[length++] = key.KeyChar; Console.Error.Write(secret ? '*' : key.KeyChar);
            }
        }
        finally { Array.Clear(buffer); }
    }
}
