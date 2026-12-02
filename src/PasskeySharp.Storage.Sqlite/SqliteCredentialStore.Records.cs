using System.Security.Cryptography;
using Microsoft.Data.Sqlite;
using PasskeySharp.Core;

namespace PasskeySharp.Storage.Sqlite;

public sealed partial class SqliteCredentialStore
{
    private sealed record Record(byte[] Id, byte[] Metadata, CredentialInfo Info);
    private sealed class BoundStore(SqliteCredentialStore owner, long epoch) : ICredentialStore
    {
        public ValueTask<IReadOnlyList<CredentialInfo>> FindAsync(string rpId, CancellationToken cancellationToken)
            => owner.FindCoreAsync(epoch, rpId, cancellationToken);
        public ValueTask<CredentialSource?> ReadAsync(string rpId, string credentialId, CancellationToken cancellationToken)
            => owner.ReadCoreAsync(epoch, rpId, credentialId, cancellationToken);
        public ValueTask SaveAsync(CredentialSource credential, IReadOnlyList<string> excludedCredentialIds, CancellationToken cancellationToken)
            => owner.SaveCoreAsync(epoch, credential, excludedCredentialIds, cancellationToken);
    }

    /// <inheritdoc/>
    public ValueTask<IReadOnlyList<CredentialInfo>> FindAsync(string rpId, CancellationToken cancellationToken = default)
        => OpenSession().Store.FindAsync(rpId, cancellationToken);

    /// <inheritdoc/>
    public ValueTask<CredentialSource?> ReadAsync(string rpId, string credentialId, CancellationToken cancellationToken = default)
        => OpenSession().Store.ReadAsync(rpId, credentialId, cancellationToken);

    /// <inheritdoc/>
    public ValueTask SaveAsync(CredentialSource credential, IReadOnlyList<string> excludedCredentialIds, CancellationToken cancellationToken = default)
        => OpenSession().Store.SaveAsync(credential, excludedCredentialIds, cancellationToken);

    private ValueTask<IReadOnlyList<CredentialInfo>> FindCoreAsync(long epoch, string rpId, CancellationToken token)
    {
        ArgumentException.ThrowIfNullOrEmpty(rpId);
        return ExecuteAsync<IReadOnlyList<CredentialInfo>>(epoch, write: false, (connection, transaction, session) =>
            Array.AsReadOnly(Records(connection, transaction, session).Where(r => r.Info.RpId == rpId).Select(r => r.Info).ToArray()), token);
    }

    private ValueTask<CredentialSource?> ReadCoreAsync(long epoch, string rpId, string credentialId, CancellationToken token)
    {
        ArgumentException.ThrowIfNullOrEmpty(rpId);
        ArgumentException.ThrowIfNullOrEmpty(credentialId);
        return ExecuteAsync<CredentialSource?>(epoch, write: false, (connection, transaction, session) =>
        {
            var row = Records(connection, transaction, session).SingleOrDefault(r => r.Info.Id == credentialId && r.Info.RpId == rpId);
            if (row is null) return null;
            using var command = connection.CreateCommand();
            command.Transaction = transaction;
            command.CommandText = "SELECT secret FROM credentials WHERE record_id=$id;";
            command.Parameters.AddWithValue("$id", row.Id);
            var secret = command.ExecuteScalar() as byte[] ?? throw VaultHeader.Invalid();
            return CredentialSource.FromProtectedStorage(new ProtectedCredential(row.Metadata, secret), session.Key, Context(session.Header, row.Id),
                () => AcquireCredentialUse(epoch, row.Id, row.Metadata, secret, token));
        }, token);
    }

    private async ValueTask SaveCoreAsync(long epoch, CredentialSource credential, IReadOnlyList<string> excludedIds, CancellationToken token)
    {
        ArgumentNullException.ThrowIfNull(credential);
        ArgumentNullException.ThrowIfNull(excludedIds);
        if (excludedIds.Count > 64) throw new PasskeyException(PasskeyError.InvalidRequest, "Too many excluded IDs.");
        var excluded = excludedIds.ToHashSet(StringComparer.Ordinal);
        await ExecuteAsync(epoch, write: true, (connection, transaction, session) =>
        {
            var rows = Records(connection, transaction, session);
            var info = credential.Info;
            var scoped = rows.Where(r => r.Info.RpId == info.RpId).ToArray();
            if (scoped.Any(r => excluded.Contains(r.Info.Id)))
                throw new PasskeyException(PasskeyError.CredentialExcluded, "A credential is excluded.");
            if (rows.Any(r => r.Info.Id == info.Id))
                throw new PasskeyException(PasskeyError.InvalidCredential, "Credential ID already exists.");
            var replaced = info.Discoverable ? scoped.Where(r => r.Info.Discoverable
                && r.Info.User.UserHandle.AsSpan().SequenceEqual(info.User.UserHandle)).ToArray() : [];
            if (rows.Count - replaced.Length >= VaultDatabase.MaximumRecords || scoped.Length - replaced.Length >= 1024)
                throw new PasskeyException(PasskeyError.InvalidRequest, "Credential capacity reached.");
            var id = RandomNumberGenerator.GetBytes(32);
            var protectedData = credential.ProtectForStorage(session.Key, Context(session.Header, id));
            using var insert = connection.CreateCommand();
            insert.Transaction = transaction;
            insert.CommandText = "INSERT INTO credentials(record_id,metadata,secret) VALUES($id,$metadata,$secret);";
            insert.Parameters.AddWithValue("$id", id);
            insert.Parameters.AddWithValue("$metadata", protectedData.Metadata);
            insert.Parameters.AddWithValue("$secret", protectedData.Secret);
            insert.ExecuteNonQuery();
            foreach (var row in replaced) DeleteRow(connection, transaction, row.Id);
            return true;
        }, token).ConfigureAwait(false);
    }

    /// <summary>Deletes a matching credential in an unlocked vault. The trusted host must authorize this management action.</summary>
    public async Task<bool> DeleteAsync(string rpId, string credentialId, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(rpId);
        ArgumentException.ThrowIfNullOrEmpty(credentialId);
        var session = Volatile.Read(ref _session) ?? throw new VaultException(VaultError.Locked, "Vault is locked.");
        return await ExecuteAsync(session.Epoch, write: true, (connection, transaction, active) =>
        {
            var row = Records(connection, transaction, active).SingleOrDefault(r => r.Info.Id == credentialId && r.Info.RpId == rpId);
            if (row is null) return false;
            DeleteRow(connection, transaction, row.Id);
            return true;
        }, cancellationToken).ConfigureAwait(false);
    }

    private async ValueTask<T> ExecuteAsync<T>(long epoch, bool write,
        Func<SqliteConnection, SqliteTransaction, Session, T> action, CancellationToken token)
    {
        await _gate.WaitAsync(token).ConfigureAwait(false);
        T? result = default;
        var returned = false;
        try
        {
            var session = RequireSession(epoch);
            if (write) RequireWritableFormat(session);
            using var connection = _database.Connect();
            using var transaction = connection.BeginTransaction(deferred: !write);
            CheckHeader(connection, transaction, session);
            result = action(connection, transaction, session);
            token.ThrowIfCancellationRequested();
            if (write) WriteObserver?.Invoke(VaultWritePhase.BeforeCommit);
            token.ThrowIfCancellationRequested();
            transaction.Commit();
            if (write) WriteObserver?.Invoke(VaultWritePhase.AfterCommit);
            Touch();
            returned = true;
            return result;
        }
        catch (PasskeyException error) when (error.Error == PasskeyError.InvalidCredential)
        { InvalidateSession(); throw VaultHeader.Invalid(); }
        catch (VaultException error) when (error.Error == VaultError.InvalidFormat)
        { InvalidateSession(); throw; }
        finally
        {
            if (!returned && result is IDisposable owned) owned.Dispose();
            _gate.Release();
        }
    }

    private static List<Record> Records(SqliteConnection connection, SqliteTransaction transaction, Session session)
    {
        var result = new List<Record>();
        var identities = new HashSet<string>(StringComparer.Ordinal);
        foreach (var row in VaultDatabase.ReadMetadata(connection, transaction))
        {
            var info = CredentialSource.ReadProtectedMetadata(row.Metadata, session.Key, Context(session.Header, row.Id));
            if (!identities.Add(info.Id)) throw VaultHeader.Invalid();
            result.Add(new Record(row.Id, row.Metadata, info));
        }
        return result;
    }

    private static void RequireWritableFormat(Session session)
    {
        if (session.Header.FormatVersion != 2)
            throw new VaultException(VaultError.UpgradeRequired, "Upgrade the vault explicitly before writing with this SDK.");
    }

    private static byte[] Context(VaultHeader header, byte[] recordId)
        => [.. "PasskeySharp.Sqlite.Record.v1\0"u8, .. header.VaultId, .. recordId];

    private static void DeleteRow(SqliteConnection connection, SqliteTransaction transaction, byte[] id)
    {
        using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = "DELETE FROM credentials WHERE record_id=$id;";
        command.Parameters.AddWithValue("$id", id);
        if (command.ExecuteNonQuery() != 1) throw VaultHeader.Invalid();
    }
}
