using System.Security.Cryptography;
using Microsoft.Data.Sqlite;

namespace PasskeySharp.Storage.Sqlite;

public sealed partial class SqliteCredentialStore
{
    /// <summary>Explicitly upgrades an unlocked v1 vault to v2 without changing credentials. Old SDKs then refuse to open it.</summary>
    /// <remarks>Requires the current password. Success refreshes this session and invalidates pending ceremonies.
    /// Keep a safe file-system backup before upgrading; downgrading the format is not supported.</remarks>
    public async Task UpgradeAsync(ReadOnlyMemory<char> password, CancellationToken cancellationToken = default)
    {
        VaultHeader.ValidatePassword(password.Span, creating: false);
        var captured = CaptureManagementSession(cancellationToken);
        using var operation = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, captured.Token);
        cancellationToken = operation.Token;
        var copy = password.ToArray();
        var entered = false;
        try
        {
            await _gate.WaitAsync(cancellationToken).ConfigureAwait(false); entered = true;
            var session = RequireSession(captured.Epoch);
            using var connection = _database.Connect();
            await AuthenticateManagement(connection, session, copy, cancellationToken).ConfigureAwait(false);
            if (session.Header.FormatVersion == 2) { Touch(); return; }
            var header = await Rewrap(session, copy, cancellationToken).ConfigureAwait(false);
            using var transaction = connection.BeginTransaction(deferred: false);
            CheckHeader(connection, transaction, session);
            using (var command = connection.CreateCommand())
            {
                command.Transaction = transaction; command.CommandText = "PRAGMA user_version=2;"; command.ExecuteNonQuery();
            }
            VaultDatabase.SetHeader(connection, transaction, header, insert: false);
            CommitManagement(transaction, session, header, cancellationToken);
        }
        finally { Array.Clear(copy); if (entered) _gate.Release(); }
    }

    private Session CaptureManagementSession(CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        ThrowDisposed();
        return Volatile.Read(ref _session) ?? throw new VaultException(VaultError.Locked, "Vault is locked.");
    }

    private async Task AuthenticateManagement(SqliteConnection connection, Session session, char[] password, CancellationToken token)
    {
        CheckPasswordBackoff(); CheckHeader(connection, null, session);
        byte[]? candidate = null;
        try
        {
            try { candidate = await Task.Run(() => session.Header.Unwrap(password, token), token).ConfigureAwait(false); }
            catch (VaultException error) when (error.Error == VaultError.AuthenticationFailed) { PasswordFailed(); throw; }
            token.ThrowIfCancellationRequested(); CheckHeader(connection, null, session);
            if (!CryptographicOperations.FixedTimeEquals(candidate, session.Key)) throw VaultHeader.Invalid();
            _failedAttempts = 0; _nextPasswordAttempt = 0;
        }
        finally { if (candidate is not null) CryptographicOperations.ZeroMemory(candidate); }
    }

    private static Task<VaultHeader> Rewrap(Session session, char[] password, CancellationToken token)
        => Task.Run(() => VaultHeader.Wrap(session.Key, password, session.Header.Kdf, session.Header.VaultId,
            checked(session.Header.Generation + 1), formatVersion: 2, cancellationToken: token), token);

    private void CommitManagement(SqliteTransaction transaction, Session session, VaultHeader header, CancellationToken token)
    {
        var key = session.Key.ToArray();
        try
        {
            token.ThrowIfCancellationRequested(); WriteObserver?.Invoke(VaultWritePhase.BeforeCommit);
            token.ThrowIfCancellationRequested(); transaction.Commit();
            InvalidateSession(); SetSession(key, header); key = [];
            WriteObserver?.Invoke(VaultWritePhase.AfterCommit);
        }
        finally { CryptographicOperations.ZeroMemory(key); }
    }
}
