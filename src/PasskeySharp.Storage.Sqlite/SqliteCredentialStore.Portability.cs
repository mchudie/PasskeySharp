using System.Security.Cryptography;
using Microsoft.Data.Sqlite;
using PasskeySharp.Core;

namespace PasskeySharp.Storage.Sqlite;

public sealed partial class SqliteCredentialStore
{
    /// <summary>Exports one complete, unencrypted credential after fresh vault authentication. Does not change BS.</summary>
    /// <remarks>The trusted host must obtain explicit export consent. The returned string contains a private key;
    /// it is independent of this vault and cannot be revoked by locking or deleting the source.</remarks>
    public Task<string> ExportCredentialUnencryptedAsync(string rpId, string credentialId, ReadOnlyMemory<char> vaultPassword,
        CancellationToken cancellationToken = default)
        => ExportCredentialCoreAsync(rpId, credentialId, vaultPassword, (source, _) => PasskeyData.SerializeUnencrypted(source), cancellationToken);

    /// <summary>Exports one complete credential protected by an independent password, without changing BS.</summary>
    public async Task<string> ExportCredentialWithPasswordAsync(string rpId, string credentialId, ReadOnlyMemory<char> vaultPassword,
        ReadOnlyMemory<char> exportPassword, PasskeyDataPasswordOptions? options = null, CancellationToken cancellationToken = default)
    {
        if (exportPassword.Length is < 12 or > 1024) throw new ArgumentException("Export passwords must contain 12–1024 characters.", nameof(exportPassword));
        var password = exportPassword.ToArray();
        try { return await ExportCredentialCoreAsync(rpId, credentialId, vaultPassword,
            (source, token) => PasskeyData.SerializeWithPassword(source, password, options, token), cancellationToken).ConfigureAwait(false); }
        finally { Array.Clear(password); }
    }

    /// <summary>Exports one complete credential protected by an independent 32-byte key, without changing BS.</summary>
    public async Task<string> ExportCredentialWithKeyAsync(string rpId, string credentialId, ReadOnlyMemory<char> vaultPassword,
        ReadOnlyMemory<byte> exportKey, CancellationToken cancellationToken = default)
    {
        if (exportKey.Length != 32) throw new ArgumentException("A 32-byte export key is required.", nameof(exportKey));
        var key = exportKey.ToArray();
        try { return await ExportCredentialCoreAsync(rpId, credentialId, vaultPassword,
            (source, _) => PasskeyData.SerializeWithKey(source, key), cancellationToken).ConfigureAwait(false); }
        finally { CryptographicOperations.ZeroMemory(key); }
    }

    private async Task<string> ExportCredentialCoreAsync(string rpId, string credentialId, ReadOnlyMemory<char> vaultPassword,
        Func<CredentialSource, CancellationToken, string> encode, CancellationToken token)
    {
        Validation.RpId(rpId); Validation.CredentialId(credentialId);
        VaultHeader.ValidatePassword(vaultPassword.Span, creating: false);
        var captured = CaptureManagementSession(token);
        using var operation = CancellationTokenSource.CreateLinkedTokenSource(token, captured.Token);
        token = operation.Token;
        var password = vaultPassword.ToArray(); var entered = false;
        try
        {
            await _gate.WaitAsync(token).ConfigureAwait(false); entered = true;
            var session = RequireSession(captured.Epoch);
            using var connection = _database.Connect();
            await AuthenticateManagement(connection, session, password, token).ConfigureAwait(false);
            using var transaction = connection.BeginTransaction(deferred: _options.ReadOnly);
            CheckHeader(connection, transaction, session);
            var row = Records(connection, transaction, session).SingleOrDefault(r => r.Info.RpId == rpId && r.Info.Id == credentialId)
                ?? throw new PasskeyException(PasskeyError.NoCredentials, "No matching credential.");
            using var command = connection.CreateCommand(); command.Transaction = transaction;
            command.CommandText = "SELECT secret FROM credentials WHERE record_id=$id;"; command.Parameters.AddWithValue("$id", row.Id);
            var secret = command.ExecuteScalar() as byte[] ?? throw VaultHeader.Invalid();
            using var source = CredentialSource.FromProtectedStorage(new ProtectedCredential(row.Metadata, secret), session.Key, Context(session.Header, row.Id));
            var output = await Task.Run(() => encode(source, token), token).ConfigureAwait(false);
            token.ThrowIfCancellationRequested(); transaction.Commit();
            // Read-only handles cannot reserve the writer. Revalidate outside their snapshot, as signing does.
            if (_options.ReadOnly) { CheckHeader(connection, null, session); CheckRecord(connection, null, row.Id, row.Metadata, secret); }
            token.ThrowIfCancellationRequested(); Touch();
            return output;
        }
        finally { Array.Clear(password); if (entered) _gate.Release(); }
    }

    /// <summary>Atomically imports one validated credential after fresh vault authentication. Returns true only for a new record.</summary>
    /// <remarks>Deserialize any supported PasskeyData form first. Conflicting identities or discoverable account bindings reject;
    /// identical credentials retain the target's BS. A new record preserves the input BS. No implicit replacement or backup marking occurs.</remarks>
    public async Task<bool> ImportCredentialAsync(CredentialSource credential, ReadOnlyMemory<char> vaultPassword,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(credential);
        VaultHeader.ValidatePassword(vaultPassword.Span, creating: false);
        var captured = CaptureManagementSession(cancellationToken);
        using var operation = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, captured.Token);
        var token = operation.Token;
        // Honor the source store's usage guard before acquiring the destination gate (also supports importing from this vault).
        var bytes = PasskeyData.SerializeUnencryptedBytes(credential);
        CredentialSource source;
        try { source = PasskeyData.DeserializeUnencryptedBytes(bytes); }
        finally { CryptographicOperations.ZeroMemory(bytes); }
        using (source)
        {
            var password = vaultPassword.ToArray(); var entered = false;
            try
            {
                await _gate.WaitAsync(token).ConfigureAwait(false); entered = true;
                var session = RequireSession(captured.Epoch); RequireWritableFormat(session);
                using var connection = _database.Connect();
                await AuthenticateManagement(connection, session, password, token).ConfigureAwait(false);
                var header = await Rewrap(session, password, token).ConfigureAwait(false);
                using var transaction = connection.BeginTransaction(deferred: false); CheckHeader(connection, transaction, session);
                var rows = Records(connection, transaction, session);
                var existing = rows.SingleOrDefault(r => r.Info.Id == source.Info.Id);
                if (existing is not null)
                {
                    using var stored = ReadSource(connection, transaction, session, existing);
                    if (!SameIdentity(stored, source)) throw Conflict();
                    token.ThrowIfCancellationRequested(); transaction.Commit(); Touch(); return false;
                }
                if (source.Info.Discoverable && rows.Any(r => r.Info.Discoverable && r.Info.RpId == source.Info.RpId
                    && r.Info.User.UserHandle.AsSpan().SequenceEqual(source.Info.User.UserHandle))) throw Conflict();
                if (rows.Count >= VaultDatabase.MaximumRecords || rows.Count(r => r.Info.RpId == source.Info.RpId) >= 1024) throw Conflict();
                WriteSource(connection, transaction, session, source, RandomNumberGenerator.GetBytes(32), insert: true);
                VaultDatabase.SetHeader(connection, transaction, header, insert: false);
                CommitManagement(transaction, session, header, token); return true;
            }
            finally { Array.Clear(password); if (entered) _gate.Release(); }
        }
    }

    /// <summary>Records the host-confirmed backup state for one credential, separately from serialization and ordinary authentication.</summary>
    /// <remarks>Only call with true after a backup/shared copy is durably available; false does not revoke other copies.</remarks>
    public async Task SetCredentialBackupStateAsync(string rpId, string credentialId, bool backedUp,
        ReadOnlyMemory<char> vaultPassword, CancellationToken cancellationToken = default)
    {
        Validation.RpId(rpId); Validation.CredentialId(credentialId); VaultHeader.ValidatePassword(vaultPassword.Span, creating: false);
        var captured = CaptureManagementSession(cancellationToken);
        using var operation = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, captured.Token);
        var token = operation.Token; var password = vaultPassword.ToArray(); var entered = false;
        try
        {
            await _gate.WaitAsync(token).ConfigureAwait(false); entered = true;
            var session = RequireSession(captured.Epoch); RequireWritableFormat(session);
            using var connection = _database.Connect();
            await AuthenticateManagement(connection, session, password, token).ConfigureAwait(false);
            var header = await Rewrap(session, password, token).ConfigureAwait(false);
            using var transaction = connection.BeginTransaction(deferred: false); CheckHeader(connection, transaction, session);
            var row = Records(connection, transaction, session).SingleOrDefault(r => r.Info.RpId == rpId && r.Info.Id == credentialId)
                ?? throw new PasskeyException(PasskeyError.NoCredentials, "No matching credential.");
            if (row.Info.BackupState == backedUp)
            {
                token.ThrowIfCancellationRequested(); transaction.Commit(); Touch(); return;
            }
            using var source = ReadSource(connection, transaction, session, row);
            using var updated = source.WithBackupState(backedUp);
            WriteSource(connection, transaction, session, updated, row.Id, insert: false);
            VaultDatabase.SetHeader(connection, transaction, header, insert: false);
            CommitManagement(transaction, session, header, token);
        }
        finally { Array.Clear(password); if (entered) _gate.Release(); }
    }
}
