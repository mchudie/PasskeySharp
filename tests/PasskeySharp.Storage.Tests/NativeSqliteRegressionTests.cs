using System.IO.MemoryMappedFiles;
using Microsoft.Data.Sqlite;

namespace PasskeySharp.Storage.Tests;

public sealed class NativeSqliteRegressionTests
{
    public static bool OnWindows => OperatingSystem.IsWindows();

    // SQLite fix 7c103a0b7d: another process may retain the shm mapping briefly after dropping its DMS lock.
    [Fact(Skip = "This reproduces Windows shared-memory file semantics.", SkipUnless = nameof(OnWindows))]
    public async Task ReopeningWalWhileAnUnownedSharedMemoryViewExistsDoesNotFailToTruncate()
    {
        await using var f = await VaultFixture.Create();
        using var keeper = new SqliteConnection(new SqliteConnectionStringBuilder
        { DataSource = f.Path, Mode = SqliteOpenMode.ReadWrite, Pooling = false }.ToString());
        keeper.Open();
        using (var command = keeper.CreateCommand())
        {
            command.CommandText = "SELECT count(*) FROM vault_header;";
            Assert.Equal(1L, command.ExecuteScalar());
        }
        // Retain an OS mapping without a SQLite DMS lock; keep the file name available for reopening.
        using var file = new FileStream(f.Path + "-shm", FileMode.Open, FileAccess.ReadWrite, FileShare.ReadWrite);
        using var mapping = MemoryMappedFile.CreateFromFile(file, null, 0, MemoryMappedFileAccess.ReadWrite, HandleInheritability.None, leaveOpen: true);
        using var view = mapping.CreateViewAccessor();
        keeper.Close();
        Assert.Empty(await f.Vault.FindAsync("example.com", TestContext.Current.CancellationToken));
    }
}
