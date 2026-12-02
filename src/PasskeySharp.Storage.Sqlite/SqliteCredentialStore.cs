using System.Diagnostics;
using System.Security.Cryptography;
using Microsoft.Data.Sqlite;
using PasskeySharp.Core;

namespace PasskeySharp.Storage.Sqlite;

/// <summary>An optional password-protected SQLite vault. Private keys and account metadata are authenticated ciphertext on disk.</summary>
public sealed partial class SqliteCredentialStore : ICredentialStore, ICredentialStoreSessionProvider, IDisposable, IAsyncDisposable
{
    private readonly SemaphoreSlim _gate = new(1, 1);
    private readonly SqliteVaultOptions _options;
    private readonly VaultDatabase _database;
    private readonly Timer _idleTimer;
    private Session? _session;
    private long _nextEpoch;
    private long _lastActivity;
    private long _nextPasswordAttempt;
    private int _failedAttempts;
    private bool _disposed;

    private sealed class Session
    {
        internal readonly byte[] Key;
        internal readonly VaultHeader Header;
        internal readonly long Epoch;
        internal readonly CancellationTokenSource Cancellation = new();
        internal readonly CancellationToken Token;
        internal Session(byte[] key, VaultHeader header, long epoch)
        {
            Key = key;
            Header = header;
            Epoch = epoch;
            Token = Cancellation.Token;
        }
    }

    private SqliteCredentialStore(string path, SqliteVaultOptions options)
    {
        _options = options;
        _database = new VaultDatabase(path, options);
        _idleTimer = new Timer(_ => IdleTick(), null, Timeout.InfiniteTimeSpan, Timeout.InfiniteTimeSpan);
    }

    /// <summary>Whether this process currently owns an unlocked session; another process may still invalidate it on the next access.</summary>
    public bool IsUnlocked => Volatile.Read(ref _session) is not null;

    /// <summary>Explicitly creates a new vault. Never overwrites an existing file. The returned vault is unlocked.</summary>
    public static async Task<SqliteCredentialStore> CreateAsync(string path, ReadOnlyMemory<char> password,
        SqliteVaultOptions? options = null, CancellationToken cancellationToken = default)
    {
        var policy = options ?? new SqliteVaultOptions();
        policy.Validate();
        if (policy.ReadOnly) throw new ArgumentException("A new vault cannot be read-only.", nameof(options));
        VaultHeader.ValidatePassword(password.Span, creating: true);
        var fullPath = Path.GetFullPath(path);
        var copy = password.ToArray();
        var key = RandomNumberGenerator.GetBytes(32);
        SqliteCredentialStore? vault = null;
        try
        {
            var header = await Task.Run(() => VaultHeader.Wrap(key, copy, policy.Kdf, cancellationToken: cancellationToken), cancellationToken).ConfigureAwait(false);
            cancellationToken.ThrowIfCancellationRequested();
            var fileOptions = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.ReadWrite, Share = FileShare.None };
            if (!OperatingSystem.IsWindows()) fileOptions.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
            using (new FileStream(fullPath, fileOptions)) { }
            vault = new SqliteCredentialStore(fullPath, policy);
            using (var connection = vault._database.Connect())
            {
                using (var command = connection.CreateCommand()) { command.CommandText = "PRAGMA journal_mode=WAL;"; command.ExecuteNonQuery(); }
                using var transaction = connection.BeginTransaction(deferred: false);
                using (var command = connection.CreateCommand()) { command.Transaction = transaction; command.CommandText = VaultDatabase.Schema; command.ExecuteNonQuery(); }
                VaultDatabase.SetHeader(connection, transaction, header, insert: true);
                cancellationToken.ThrowIfCancellationRequested();
                transaction.Commit();
            }
            vault.SetSession(key, header);
            key = [];
            return vault;
        }
        catch { vault?.Dispose(); throw; } // A failed new file is never silently repaired or reused.
        finally { Array.Clear(copy); CryptographicOperations.ZeroMemory(key); }
    }

    /// <summary>Opens an existing vault in the locked state. Missing, incompatible or malformed files are never initialized.</summary>
    public static Task<SqliteCredentialStore> OpenAsync(string path, SqliteVaultOptions? options = null, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var policy = options ?? new SqliteVaultOptions();
        policy.Validate();
        var vault = new SqliteCredentialStore(Path.GetFullPath(path), policy);
        try
        {
            using var connection = vault._database.Connect();
            using var command = connection.CreateCommand();
            command.CommandText = "PRAGMA user_version;";
            var version = Convert.ToInt32(command.ExecuteScalar());
            if (version is not (1 or 2) || VaultDatabase.ReadHeader(connection).FormatVersion != version) throw VaultHeader.Invalid();
            return Task.FromResult(vault);
        }
        catch { vault.Dispose(); throw; }
    }

    /// <summary>Authenticates the password and starts a fresh unlocked session. Existing pending ceremonies are invalidated.</summary>
    public async Task UnlockAsync(ReadOnlyMemory<char> password, CancellationToken cancellationToken = default)
    {
        VaultHeader.ValidatePassword(password.Span, creating: false);
        var copy = password.ToArray();
        byte[]? key = null;
        var entered = false;
        try
        {
            await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
            entered = true;
            ThrowDisposed();
            CheckPasswordBackoff();
            InvalidateSession();
            using var connection = _database.Connect();
            var header = VaultDatabase.ReadHeader(connection);
            try { key = await Task.Run(() => header.Unwrap(copy, cancellationToken), cancellationToken).ConfigureAwait(false); }
            catch (VaultException error) when (error.Error == VaultError.AuthenticationFailed) { PasswordFailed(); throw; }
            cancellationToken.ThrowIfCancellationRequested();
            var latest = VaultDatabase.ReadHeader(connection);
            if (!latest.Bytes.AsSpan().SequenceEqual(header.Bytes)) throw new VaultException(VaultError.SessionChanged, "Vault changed while unlocking.");
            _failedAttempts = 0;
            _nextPasswordAttempt = 0;
            SetSession(key, header);
            key = null;
        }
        finally { if (key is not null) CryptographicOperations.ZeroMemory(key); Array.Clear(copy); if (entered) _gate.Release(); }
    }

    /// <summary>Checks the current password afresh for one user-verification operation. An earlier unlock is not UV.</summary>
    public async Task<bool> VerifyPasswordAsync(ReadOnlyMemory<char> password, CancellationToken cancellationToken = default)
    {
        VaultHeader.ValidatePassword(password.Span, creating: false);
        var copy = password.ToArray();
        byte[]? candidate = null;
        var entered = false;
        try
        {
            await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
            entered = true;
            var session = RequireSession(null);
            CheckPasswordBackoff();
            using var connection = _database.Connect();
            CheckHeader(connection, null, session);
            try { candidate = await Task.Run(() => session.Header.Unwrap(copy, cancellationToken), cancellationToken).ConfigureAwait(false); }
            catch (VaultException error) when (error.Error == VaultError.AuthenticationFailed) { PasswordFailed(); return false; }
            cancellationToken.ThrowIfCancellationRequested();
            CheckHeader(connection, null, session);
            if (!CryptographicOperations.FixedTimeEquals(candidate, session.Key)) throw VaultHeader.Invalid();
            _failedAttempts = 0;
            _nextPasswordAttempt = 0;
            Touch();
            return true;
        }
        finally { if (candidate is not null) CryptographicOperations.ZeroMemory(candidate); Array.Clear(copy); if (entered) _gate.Release(); }
    }

    /// <summary>Rewraps the same data key atomically with a new password and invalidates all previous sessions.</summary>
    public async Task ChangePasswordAsync(ReadOnlyMemory<char> currentPassword, ReadOnlyMemory<char> newPassword,
        CancellationToken cancellationToken = default)
    {
        VaultHeader.ValidatePassword(currentPassword.Span, creating: false);
        VaultHeader.ValidatePassword(newPassword.Span, creating: true);
        var captured = CaptureManagementSession(cancellationToken);
        using var operation = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, captured.Token);
        cancellationToken = operation.Token;
        var current = currentPassword.ToArray();
        var next = newPassword.ToArray();
        byte[]? checkedKey = null;
        var entered = false;
        try
        {
            await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
            entered = true;
            var session = RequireSession(captured.Epoch);
            CheckPasswordBackoff();
            using var connection = _database.Connect();
            CheckHeader(connection, null, session);
            try { checkedKey = await Task.Run(() => session.Header.Unwrap(current, cancellationToken), cancellationToken).ConfigureAwait(false); }
            catch (VaultException error) when (error.Error == VaultError.AuthenticationFailed) { PasswordFailed(); throw; }
            if (!CryptographicOperations.FixedTimeEquals(checkedKey, session.Key)) throw VaultHeader.Invalid();
            var header = await Task.Run(() => VaultHeader.Wrap(checkedKey, next, session.Header.Kdf, session.Header.VaultId,
                checked(session.Header.Generation + 1), session.Header.FormatVersion, cancellationToken), cancellationToken).ConfigureAwait(false);
            using var transaction = connection.BeginTransaction(deferred: false);
            CheckHeader(connection, transaction, session);
            VaultDatabase.SetHeader(connection, transaction, header, insert: false);
            cancellationToken.ThrowIfCancellationRequested();
            WriteObserver?.Invoke(VaultWritePhase.BeforeCommit);
            cancellationToken.ThrowIfCancellationRequested();
            transaction.Commit();
            InvalidateSession(); // No continuing with an approval tied to the previous password/session.
            WriteObserver?.Invoke(VaultWritePhase.AfterCommit);
            _failedAttempts = 0;
            _nextPasswordAttempt = 0;
        }
        finally { if (checkedKey is not null) CryptographicOperations.ZeroMemory(checkedKey); Array.Clear(current); Array.Clear(next); if (entered) _gate.Release(); }
    }

    /// <summary>Clears the in-memory data key and invalidates pending ceremony views.</summary>
    public async Task LockAsync(CancellationToken cancellationToken = default)
    {
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try { ThrowDisposed(); InvalidateSession(); }
        finally { _gate.Release(); }
    }

    /// <inheritdoc/>
    public CredentialStoreSession OpenSession()
    {
        ThrowDisposed();
        var session = Volatile.Read(ref _session) ?? throw new VaultException(VaultError.Locked, "Vault is locked.");
        return new CredentialStoreSession(new BoundStore(this, session.Epoch), session.Token);
    }

    private void SetSession(byte[] key, VaultHeader header)
    {
        Volatile.Write(ref _session, new Session(key, header, ++_nextEpoch));
        Touch();
    }

    private Session RequireSession(long? epoch)
    {
        ThrowDisposed();
        var session = _session ?? throw new VaultException(VaultError.Locked, "Vault is locked.");
        if (Stopwatch.GetElapsedTime(_lastActivity) >= _options.IdleTimeout)
        {
            InvalidateSession();
            throw new VaultException(VaultError.Locked, "Vault expired after inactivity.");
        }
        if (epoch is not null && epoch != session.Epoch) throw new VaultException(VaultError.SessionChanged, "Vault session changed.");
        return session;
    }

    private void CheckHeader(SqliteConnection connection, SqliteTransaction? transaction, Session session)
    {
        VaultHeader header;
        try { header = VaultDatabase.ReadHeader(connection, transaction); }
        catch { InvalidateSession(); throw; }
        if (!header.Bytes.AsSpan().SequenceEqual(session.Header.Bytes))
        {
            InvalidateSession();
            throw new VaultException(VaultError.SessionChanged, "Vault header changed; unlock again.");
        }
    }

    private void Touch()
    {
        _lastActivity = Stopwatch.GetTimestamp();
        _idleTimer.Change(_options.IdleTimeout, Timeout.InfiniteTimeSpan);
    }

    private void InvalidateSession()
    {
        var old = Interlocked.Exchange(ref _session, null);
        _idleTimer.Change(Timeout.InfiniteTimeSpan, Timeout.InfiniteTimeSpan);
        if (old is null) return;
        CryptographicOperations.ZeroMemory(old.Key);
        var cancelled = old.Cancellation.CancelAsync();
        _ = cancelled.ContinueWith(task => { _ = task.Exception; old.Cancellation.Dispose(); },
            CancellationToken.None, TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
    }

    private void IdleTick()
    {
        if (!_gate.Wait(0))
        {
            try { _idleTimer.Change(TimeSpan.FromMilliseconds(50), Timeout.InfiniteTimeSpan); } catch (ObjectDisposedException) { }
            return;
        }
        try
        {
            if (_disposed || _session is null) return;
            if (Stopwatch.GetElapsedTime(_lastActivity) >= _options.IdleTimeout) InvalidateSession();
            else
            {
                var remaining = _options.IdleTimeout - Stopwatch.GetElapsedTime(_lastActivity);
                _idleTimer.Change(remaining > TimeSpan.Zero ? remaining : TimeSpan.FromMilliseconds(1), Timeout.InfiniteTimeSpan);
            }
        }
        finally { _gate.Release(); }
    }

    private void CheckPasswordBackoff()
    {
        if (Stopwatch.GetTimestamp() < _nextPasswordAttempt)
            throw new VaultException(VaultError.RateLimited, "Wait before retrying the vault password.");
    }
    private void PasswordFailed()
    {
        var seconds = Math.Min(5, Math.Pow(2, Math.Min(_failedAttempts++, 3)));
        _nextPasswordAttempt = Stopwatch.GetTimestamp() + (long)(seconds * Stopwatch.Frequency);
    }
    private void ThrowDisposed() => ObjectDisposedException.ThrowIf(_disposed, this);

    /// <summary>Clears owned keys after ongoing store operations complete. In-flight copies already returned to a trusted caller are not hardware-revoked.</summary>
    public void Dispose()
    {
        _gate.Wait();
        try { if (_disposed) return; InvalidateSession(); _disposed = true; _idleTimer.Dispose(); }
        finally { _gate.Release(); }
    }
    /// <inheritdoc/>
    public async ValueTask DisposeAsync()
    {
        await _gate.WaitAsync().ConfigureAwait(false);
        try { if (_disposed) return; InvalidateSession(); _disposed = true; _idleTimer.Dispose(); }
        finally { _gate.Release(); }
    }

    internal Action<VaultWritePhase>? WriteObserver { get; set; } // Test-only fault checkpoints; no public configuration hook.
}
internal enum VaultWritePhase { BeforeCommit, AfterCommit }
