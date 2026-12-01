using Microsoft.Data.Sqlite;
using PasskeySharp.Core;

namespace PasskeySharp.Storage.Sqlite;

public sealed partial class SqliteCredentialStore
{
    private IDisposable AcquireCredentialUse(long epoch, byte[] id, byte[] metadata, byte[] secret, CancellationToken token)
    {
        CredentialUseObserver?.Invoke(CredentialUsePhase.BeforeAcquire);
        _gate.Wait(token);
        SqliteConnection? connection = null;
        SqliteTransaction? transaction = null;
        try
        {
            var session = RequireSession(epoch);
            connection = _database.Connect();
            // A reserved writer lock serializes signing with other handles' password/record mutations.
            // Read-only handles cannot acquire it; they additionally revalidate in a fresh snapshot on release.
            transaction = connection.BeginTransaction(deferred: _options.ReadOnly);
            CheckHeader(connection, transaction, session);
            CheckRecord(connection, transaction, id, metadata, secret);
            token.ThrowIfCancellationRequested();
            CredentialUseObserver?.Invoke(CredentialUsePhase.Acquired);
            return new CredentialUseLease(this, session, connection, transaction, id, metadata, secret, token);
        }
        catch
        {
            try { transaction?.Dispose(); }
            finally { try { connection?.Dispose(); } finally { _gate.Release(); } }
            throw;
        }
    }

    private static void CheckRecord(SqliteConnection connection, SqliteTransaction? transaction, byte[] id, byte[] metadata, byte[] secret)
    {
        using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = "SELECT 1 FROM credentials WHERE record_id=$id AND metadata=$metadata AND secret=$secret;";
        command.Parameters.AddWithValue("$id", id);
        command.Parameters.AddWithValue("$metadata", metadata);
        command.Parameters.AddWithValue("$secret", secret);
        if (command.ExecuteScalar() is null)
            throw new PasskeyException(PasskeyError.CredentialChanged, "Credential changed before use.");
    }

    private sealed class CredentialUseLease(SqliteCredentialStore owner, Session session, SqliteConnection connection,
        SqliteTransaction transaction, byte[] id, byte[] metadata, byte[] secret, CancellationToken token) : IDisposable
    {
        private bool _disposed;
        public void Dispose()
        {
            if (_disposed) return;
            _disposed = true;
            try
            {
                token.ThrowIfCancellationRequested();
                transaction.Commit();
                if (owner._options.ReadOnly)
                {
                    owner.CheckHeader(connection, null, session);
                    CheckRecord(connection, null, id, metadata, secret);
                }
                owner.Touch();
            }
            finally
            {
                try { transaction.Dispose(); }
                finally { try { connection.Dispose(); } finally { owner._gate.Release(); } }
            }
        }
    }

    internal Action<CredentialUsePhase>? CredentialUseObserver { get; set; }
}
internal enum CredentialUsePhase { BeforeAcquire, Acquired }
