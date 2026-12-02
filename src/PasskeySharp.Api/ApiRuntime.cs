using PasskeySharp.Storage.Sqlite;

namespace PasskeySharp.Api;

internal sealed class ApiRuntime : IAsyncDisposable
{
    private readonly FileStream _lease;
    private readonly SemaphoreSlim _uploads = new(2);
    internal string DirectoryPath { get; }
    internal SqliteCredentialStore Vault { get; }
    internal PairingRegistry Pairings { get; }
    internal LocalApprovalCallback Approve { get; }

    private ApiRuntime(string directory, FileStream lease, SqliteCredentialStore vault, PairingRegistry pairings, LocalApprovalCallback approve)
        => (DirectoryPath, _lease, Vault, Pairings, Approve) = (directory, lease, vault, pairings, approve);

    internal static async Task InitializeAsync(string path, ReadOnlyMemory<char> password, CancellationToken token)
    {
        var directory = Path.GetFullPath(path);
        if (Directory.Exists(directory) && Directory.EnumerateFileSystemEntries(directory).Any())
            throw new InvalidOperationException("Initialization requires an empty service directory.");
        ServiceFiles.PrivateDirectory(directory);
        using var lease = ServiceFiles.AcquireLease(directory);
        await using var vault = await SqliteCredentialStore.CreateAsync(Path.Combine(directory, "vault.db"), password, cancellationToken: token);
        PairingRegistry.Initialize(directory);
        ServiceFiles.PrivateDirectory(Path.Combine(directory, "backups"));
        ServiceFiles.PrivateDirectory(Path.Combine(directory, "uploads"));
    }

    internal static async Task<ApiRuntime> OpenAsync(string path, LocalApprovalCallback approve, CancellationToken token)
    {
        var directory = ServiceFiles.ReadDirectory(path);
        var lease = ServiceFiles.AcquireLease(directory);
        SqliteCredentialStore? vault = null;
        PairingRegistry? pairings = null;
        try
        {
            pairings = new PairingRegistry(directory);
            vault = await SqliteCredentialStore.OpenAsync(Path.Combine(directory, "vault.db"), cancellationToken: token);
            ServiceFiles.PrivateDirectory(Path.Combine(directory, "backups"));
            ServiceFiles.PrivateDirectory(Path.Combine(directory, "uploads"));
            // Only this service's encrypted, never-published uploads; paths cannot be supplied over HTTP.
            foreach (var upload in Directory.EnumerateFiles(Path.Combine(directory, "uploads"), "*.pskb")) File.Delete(upload);
            return new(directory, lease, vault, pairings, approve);
        }
        catch { if (vault is not null) await vault.DisposeAsync(); pairings?.Dispose(); lease.Dispose(); throw; }
    }

    internal async Task<string> SaveUploadAsync(Stream input, CancellationToken token)
    {
        if (!await _uploads.WaitAsync(0, token)) throw new ApiFault(429, "upload_capacity");
        var path = Path.Combine(DirectoryPath, "uploads", Guid.NewGuid().ToString("N") + ".pskb");
        var created = false;
        try
        {
            await using var output = ServiceFiles.CreatePrivate(path); created = true;
            var buffer = new byte[81920]; long length = 0;
            while (true)
            {
                var read = await input.ReadAsync(buffer, token);
                if (read == 0) break;
                length += read;
                if (length > ServiceFiles.MaximumBackupBytes) throw new ApiFault(413, "backup_too_large");
                await output.WriteAsync(buffer.AsMemory(0, read), token);
            }
            if (length < 165) throw new ApiFault(400, "invalid_backup");
            await output.FlushAsync(token);
            return path;
        }
        catch { if (created) File.Delete(path); throw; }
        finally { _uploads.Release(); }
    }

    internal string NewBackupPath()
    {
        var directory = Path.Combine(DirectoryPath, "backups");
        var existing = new DirectoryInfo(directory).GetFiles("*.pskb");
        if (existing.Length >= 8 || existing.Sum(f => f.Length) > 8 * ServiceFiles.MaximumBackupBytes - ServiceFiles.MaximumBackupBytes)
            throw new ApiFault(409, "backup_capacity");
        return Path.Combine(directory, Guid.NewGuid().ToString("N") + ".pskb");
    }

    public async ValueTask DisposeAsync()
    {
        await Vault.DisposeAsync();
        Pairings.Dispose(); _lease.Dispose(); _uploads.Dispose();
    }
}
