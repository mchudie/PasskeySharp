using System.Security.Cryptography;
using Microsoft.Data.Sqlite;
using PasskeySharp.Core;

namespace PasskeySharp.Storage.Sqlite;

/// <summary>Atomic import outcome; existing identical credentials are not duplicated.</summary>
/// <param name="Imported">New credential count.</param>
/// <param name="AlreadyPresent">Identical credential count.</param>
public sealed record VaultImportResult(int Imported, int AlreadyPresent);

public sealed partial class SqliteCredentialStore
{
    /// <summary>Writes a new encrypted backup file and records BS=true. Requires fresh vault authentication; never overwrites a destination.</summary>
    /// <remarks>The trusted host must obtain consent for exporting. A file is flushed and published before database commit.
    /// If that commit fails or the process dies, a valid backup can exist while source BS remains unchanged.
    /// Successful management operations refresh the unlocked session and invalidate previous approvals.</remarks>
    public async Task<int> ExportBackupAsync(string destinationPath, ReadOnlyMemory<char> vaultPassword, ReadOnlyMemory<char> backupPassword,
        CancellationToken cancellationToken = default)
    {
        var destination = Path.GetFullPath(destinationPath);
        VaultHeader.ValidatePassword(vaultPassword.Span, creating: false);
        VaultHeader.ValidatePassword(backupPassword.Span, creating: true);
        var captured = CaptureManagementSession(cancellationToken);
        using var operation = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, captured.Token);
        cancellationToken = operation.Token;
        var current = vaultPassword.ToArray(); var backup = backupPassword.ToArray();
        var sources = new List<CredentialSource>();
        var entered = false; var published = false; var committed = false; var temporaryOwned = false;
        string? temporary = null;
        try
        {
            await _gate.WaitAsync(cancellationToken).ConfigureAwait(false); entered = true;
            var session = RequireSession(captured.Epoch); RequireWritableFormat(session);
            if (File.Exists(destination)) throw new IOException("Backup destination already exists.");
            using var connection = _database.Connect();
            await AuthenticateManagement(connection, session, current, cancellationToken).ConfigureAwait(false);
            var header = await Rewrap(session, current, cancellationToken).ConfigureAwait(false);
            using var transaction = connection.BeginTransaction(deferred: false);
            CheckHeader(connection, transaction, session);
            var rows = Records(connection, transaction, session);
            foreach (var row in rows) { cancellationToken.ThrowIfCancellationRequested(); sources.Add(ReadSource(connection, transaction, session, row)); }
            var file = await Task.Run(() => VaultBackupFormat.Encode(sources, backup, session.Header.Kdf, cancellationToken), cancellationToken).ConfigureAwait(false);
            foreach (var pair in rows.Zip(sources))
            {
                cancellationToken.ThrowIfCancellationRequested();
                using var backedUp = pair.Second.WithBackupState(true);
                WriteSource(connection, transaction, session, backedUp, pair.First.Id, insert: false);
            }
            VaultDatabase.SetHeader(connection, transaction, header, insert: false);
            temporary = Path.Combine(Path.GetDirectoryName(destination)!, ".passkeysharp-" + Guid.NewGuid().ToString("N") + ".tmp");
            await BackupFileWriter.WriteNewAsync(temporary, file, cancellationToken).ConfigureAwait(false);
            temporaryOwned = true;
            cancellationToken.ThrowIfCancellationRequested();
            File.Move(temporary, destination, overwrite: false); published = true; temporary = null;
            CommitManagement(transaction, session, header, cancellationToken); committed = true;
            return sources.Count;
        }
        catch (Exception error) when (published && !committed && error is not OutOfMemoryException)
        {
            throw new VaultException(VaultError.BackupStateNotRecorded, "Backup file was published, but source backup state was not confirmed. Preserve the file and reopen the vault.");
        }
        finally
        {
            try { if (temporaryOwned && temporary is not null) File.Delete(temporary); }
            finally
            {
                foreach (var source in sources) source.Dispose();
                Array.Clear(current); Array.Clear(backup); if (entered) _gate.Release();
            }
        }
    }

    /// <summary>Authenticates and imports an entire backup atomically. Conflicting IDs or discoverable account bindings reject the whole import.</summary>
    /// <remarks>The trusted host must obtain consent. Identical credentials are idempotent; accepted credentials have BS=true.
    /// Successful import refreshes the session. Copying a backup does not revoke any other copy.</remarks>
    public async Task<VaultImportResult> ImportBackupAsync(string backupPath, ReadOnlyMemory<char> vaultPassword, ReadOnlyMemory<char> backupPassword,
        CancellationToken cancellationToken = default)
    {
        var path = Path.GetFullPath(backupPath);
        VaultHeader.ValidatePassword(vaultPassword.Span, creating: false); VaultHeader.ValidatePassword(backupPassword.Span, creating: false);
        var captured = CaptureManagementSession(cancellationToken);
        using var operation = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, captured.Token);
        cancellationToken = operation.Token;
        var current = vaultPassword.ToArray(); var password = backupPassword.ToArray();
        var sources = new List<CredentialSource>(); var entered = false;
        try
        {
            await _gate.WaitAsync(cancellationToken).ConfigureAwait(false); entered = true;
            var session = RequireSession(captured.Epoch); RequireWritableFormat(session);
            using var connection = _database.Connect();
            await AuthenticateManagement(connection, session, current, cancellationToken).ConfigureAwait(false);
            var file = await ReadBackupFile(path, cancellationToken).ConfigureAwait(false);
            sources = await Task.Run(() => VaultBackupFormat.Decode(file, password, cancellationToken), cancellationToken).ConfigureAwait(false);
            var header = await Rewrap(session, current, cancellationToken).ConfigureAwait(false);
            using var transaction = connection.BeginTransaction(deferred: false);
            CheckHeader(connection, transaction, session);
            var rows = Records(connection, transaction, session);
            var imported = 0; var present = 0;
            foreach (var source in sources)
            {
                cancellationToken.ThrowIfCancellationRequested();
                var existing = rows.SingleOrDefault(r => r.Info.Id == source.Info.Id);
                if (existing is not null)
                {
                    using var stored = ReadSource(connection, transaction, session, existing);
                    if (!SameIdentity(stored, source)) throw Conflict();
                    WriteSource(connection, transaction, session, source, existing.Id, insert: false); present++;
                }
                else
                {
                    if (source.Info.Discoverable && rows.Any(r => r.Info.Discoverable && r.Info.RpId == source.Info.RpId
                        && r.Info.User.UserHandle.AsSpan().SequenceEqual(source.Info.User.UserHandle))) throw Conflict();
                    if (rows.Count >= VaultDatabase.MaximumRecords || rows.Count(r => r.Info.RpId == source.Info.RpId) >= 1024) throw Conflict();
                    var id = RandomNumberGenerator.GetBytes(32);
                    WriteSource(connection, transaction, session, source, id, insert: true);
                    rows.Add(new Record(id, [], source.Info)); imported++;
                }
            }
            VaultDatabase.SetHeader(connection, transaction, header, insert: false);
            CommitManagement(transaction, session, header, cancellationToken);
            return new(imported, present);
        }
        finally { foreach (var source in sources) source.Dispose(); Array.Clear(current); Array.Clear(password); if (entered) _gate.Release(); }
    }

    /// <summary>Records BS=false after the trusted host determines its backups are no longer available. Does not delete or revoke external copies.</summary>
    public async Task MarkBackupsUnavailableAsync(ReadOnlyMemory<char> vaultPassword, CancellationToken cancellationToken = default)
    {
        VaultHeader.ValidatePassword(vaultPassword.Span, creating: false);
        var captured = CaptureManagementSession(cancellationToken);
        using var operation = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, captured.Token);
        cancellationToken = operation.Token;
        var password = vaultPassword.ToArray(); var entered = false;
        try
        {
            await _gate.WaitAsync(cancellationToken).ConfigureAwait(false); entered = true;
            var session = RequireSession(captured.Epoch); RequireWritableFormat(session);
            using var connection = _database.Connect();
            await AuthenticateManagement(connection, session, password, cancellationToken).ConfigureAwait(false);
            var header = await Rewrap(session, password, cancellationToken).ConfigureAwait(false);
            using var transaction = connection.BeginTransaction(deferred: false); CheckHeader(connection, transaction, session);
            foreach (var row in Records(connection, transaction, session).Where(r => r.Info.BackupState))
            {
                cancellationToken.ThrowIfCancellationRequested();
                using var source = ReadSource(connection, transaction, session, row);
                using var updated = source.WithBackupState(false);
                WriteSource(connection, transaction, session, updated, row.Id, insert: false);
            }
            VaultDatabase.SetHeader(connection, transaction, header, insert: false);
            CommitManagement(transaction, session, header, cancellationToken);
        }
        finally { Array.Clear(password); if (entered) _gate.Release(); }
    }

    private static async Task<byte[]> ReadBackupFile(string path, CancellationToken token)
    {
        await using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, 4096, FileOptions.Asynchronous);
        if (stream.Length is < 165 or > VaultBackupFormat.MaximumBytes) throw VaultHeader.Invalid();
        var bytes = new byte[checked((int)stream.Length)];
        await stream.ReadExactlyAsync(bytes, token).ConfigureAwait(false);
        if (stream.ReadByte() != -1) throw VaultHeader.Invalid();
        return bytes;
    }
    private static CredentialSource ReadSource(SqliteConnection connection, SqliteTransaction transaction, Session session, Record row)
    {
        using var command = connection.CreateCommand(); command.Transaction = transaction;
        command.CommandText = "SELECT secret FROM credentials WHERE record_id=$id;"; command.Parameters.AddWithValue("$id", row.Id);
        var secret = command.ExecuteScalar() as byte[] ?? throw VaultHeader.Invalid();
        return CredentialSource.FromProtectedStorage(new ProtectedCredential(row.Metadata, secret), session.Key, Context(session.Header, row.Id));
    }
    private static void WriteSource(SqliteConnection connection, SqliteTransaction transaction, Session session, CredentialSource source, byte[] id, bool insert)
    {
        var encrypted = source.ProtectForStorage(session.Key, Context(session.Header, id));
        using var command = connection.CreateCommand(); command.Transaction = transaction;
        command.CommandText = insert ? "INSERT INTO credentials(record_id,metadata,secret) VALUES($id,$metadata,$secret);"
            : "UPDATE credentials SET metadata=$metadata,secret=$secret WHERE record_id=$id;";
        command.Parameters.AddWithValue("$id", id); command.Parameters.AddWithValue("$metadata", encrypted.Metadata); command.Parameters.AddWithValue("$secret", encrypted.Secret);
        if (command.ExecuteNonQuery() != 1) throw VaultHeader.Invalid();
    }
    private static bool SameIdentity(CredentialSource first, CredentialSource second)
        => first.Info.Id == second.Info.Id && first.Info.RpId == second.Info.RpId && first.Info.Algorithm == second.Info.Algorithm
        && first.Info.Discoverable == second.Info.Discoverable && first.Info.BackupEligible == second.Info.BackupEligible
        && first.Info.User.Name == second.Info.User.Name && first.Info.User.DisplayName == second.Info.User.DisplayName
        && first.Info.User.UserHandle.AsSpan().SequenceEqual(second.Info.User.UserHandle)
        && first.ExportSubjectPublicKeyInfo().AsSpan().SequenceEqual(second.ExportSubjectPublicKeyInfo());
    private static VaultException Conflict() => new(VaultError.BackupConflict, "Backup conflicts with an existing credential or vault capacity.");
}
