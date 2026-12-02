namespace PasskeySharp.Storage.Sqlite;

internal static class BackupFileWriter
{
    // The caller owns the file only after this method succeeds. A CreateNew collision must never delete someone else's file.
    internal static async Task WriteNewAsync(string path, ReadOnlyMemory<byte> ciphertext, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        var created = false;
        try
        {
            var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write, Share = FileShare.None, Options = FileOptions.Asynchronous };
            if (!OperatingSystem.IsWindows()) options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
            await using var stream = new FileStream(path, options);
            created = true;
            await stream.WriteAsync(ciphertext, token).ConfigureAwait(false);
            await stream.FlushAsync(token).ConfigureAwait(false);
            stream.Flush(flushToDisk: true);
        }
        catch
        {
            if (created) File.Delete(path);
            throw;
        }
    }
}
