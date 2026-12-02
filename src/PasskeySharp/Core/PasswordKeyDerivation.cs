using System.Security.Cryptography;
using System.Text;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;

namespace PasskeySharp.Core;

// Shared by the portable codec and SQLite vault. One active Argon2 job bounds aggregate in-process memory.
internal static class PasswordKeyDerivation
{
    private static readonly SemaphoreSlim Gate = new(1, 1);
    internal static byte[] Derive(ReadOnlySpan<char> password, ReadOnlySpan<byte> salt,
        int memoryKiB, int iterations, int parallelism, CancellationToken token = default)
    {
        if (password.Length is < 1 or > 1024 || salt.Length != 16) throw new ArgumentException("Invalid password or salt length.");
        new PasskeyDataPasswordOptions { MemoryKiB = memoryKiB, Iterations = iterations, Parallelism = parallelism }.Validate();
        Gate.Wait(token);
        try
        {
            token.ThrowIfCancellationRequested();
            var encoding = new UTF8Encoding(false, true);
            var input = new byte[encoding.GetByteCount(password)];
            encoding.GetBytes(password, input);
            var builder = new Argon2Parameters.Builder(Argon2Parameters.Argon2id)
                .WithVersion(Argon2Parameters.Version13).WithMemoryAsKB(memoryKiB)
                .WithIterations(iterations).WithParallelism(parallelism).WithSalt(salt.ToArray());
            var settings = builder.Build();
            var output = new byte[32];
            try
            {
                var generator = new Argon2BytesGenerator(); generator.Init(settings);
                generator.GenerateBytes(input, output);
                // BouncyCastle cannot interrupt an active derivation; never publish its result after cancellation.
                token.ThrowIfCancellationRequested();
                return output;
            }
            catch { CryptographicOperations.ZeroMemory(output); throw; }
            finally { CryptographicOperations.ZeroMemory(input); settings.Clear(); builder.Clear(); }
        }
        finally { Gate.Release(); }
    }
}
