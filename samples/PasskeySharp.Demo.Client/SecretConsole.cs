namespace PasskeySharp.Demo.Client;

internal static class SecretConsole
{
    internal static async ValueTask<char[]?> ReadAsync(string prompt, CancellationToken token)
    {
        Console.Error.Write(prompt);
        var buffer = new char[1024];
        var length = 0;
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
                {
                    if (length > 0) { buffer[--length] = '\0'; Console.Error.Write("\b \b"); }
                    continue;
                }
                if (char.IsControl(key.KeyChar)) continue;
                if (length == buffer.Length) { Console.Error.WriteLine("Password is too long."); return null; }
                buffer[length++] = key.KeyChar;
                Console.Error.Write('*');
            }
        }
        finally { Array.Clear(buffer); }
    }
}
