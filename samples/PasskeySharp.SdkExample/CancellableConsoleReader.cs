using System.Text;

namespace PasskeySharp.SdkExample;

/// <summary>Interactive-only input that yields while waiting so cancellation does not leave a pending Console.ReadLine.</summary>
internal sealed class CancellableConsoleReader : TextReader
{
    public override async ValueTask<string?> ReadLineAsync(CancellationToken cancellationToken)
    {
        var line = new StringBuilder();
        while (true)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (!Console.KeyAvailable)
            {
                await Task.Delay(25, cancellationToken);
                continue;
            }
            var key = Console.ReadKey(intercept: true);
            if (key.Key == ConsoleKey.Enter)
            {
                Console.Error.WriteLine();
                return line.ToString();
            }
            if (key.Key == ConsoleKey.Escape) return null;
            if (key.Key == ConsoleKey.Backspace)
            {
                if (line.Length > 0) { line.Length--; Console.Error.Write("\b \b"); }
                continue;
            }
            if (char.IsControl(key.KeyChar)) continue;
            if (line.Length >= 65_536)
            {
                Console.Error.WriteLine("\nInput exceeds the preview limit; operation cancelled.");
                return null;
            }
            line.Append(key.KeyChar);
            Console.Error.Write(key.KeyChar);
        }
    }
}
