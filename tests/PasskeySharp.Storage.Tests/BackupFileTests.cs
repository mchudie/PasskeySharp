using PasskeySharp.Storage.Sqlite;

namespace PasskeySharp.Storage.Tests;

public sealed class BackupFileTests
{
    [Fact]
    public async Task CreateNewCollisionDoesNotDeleteOrChangeTheExistingFile()
    {
        await using var f = await VaultFixture.Create();
        var path = Path.Combine(f.DirectoryPath, "already-owned.tmp");
        byte[] original = [1, 2, 3, 4];
        await File.WriteAllBytesAsync(path, original, TestContext.Current.CancellationToken);
        await Assert.ThrowsAsync<IOException>(() => BackupFileWriter.WriteNewAsync(path, new byte[] { 5, 6 }, TestContext.Current.CancellationToken));
        Assert.Equal(original, await File.ReadAllBytesAsync(path, TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task PrecancelledWriteDoesNotCreateATemporaryFile()
    {
        await using var f = await VaultFixture.Create();
        var path = Path.Combine(f.DirectoryPath, "cancelled.tmp");
        using var cancelled = new CancellationTokenSource(); cancelled.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => BackupFileWriter.WriteNewAsync(path, new byte[] { 5, 6 }, cancelled.Token));
        Assert.False(File.Exists(path));
    }
}
