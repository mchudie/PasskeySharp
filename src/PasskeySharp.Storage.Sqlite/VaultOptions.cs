namespace PasskeySharp.Storage.Sqlite;

/// <summary>Argon2id cost settings, stored in the authenticated vault header.</summary>
public sealed record VaultKdfParameters
{
    /// <summary>Memory in KiB; default 64 MiB, supported range 64–256 MiB.</summary>
    public int MemoryKiB { get; init; } = 65_536;
    /// <summary>Iterations; default 3, supported range 3–10.</summary>
    public int Iterations { get; init; } = 3;
    /// <summary>Parallel lanes; default 4, supported range 1–4.</summary>
    public int Parallelism { get; init; } = 4;

    internal void Validate()
    {
        if (MemoryKiB is < 65_536 or > 262_144 || Iterations is < 3 or > 10 || Parallelism is < 1 or > 4)
            throw new VaultException(VaultError.InvalidFormat, "Unsupported or excessive KDF parameters.");
    }
}

/// <summary>Host policy for an optional SQLite vault. This is not read from RP options.</summary>
public sealed class SqliteVaultOptions
{
    /// <summary>KDF settings for new vaults. Existing authenticated costs are preserved when changing passwords.</summary>
    public VaultKdfParameters Kdf { get; init; } = new();
    /// <summary>Automatically clear the unlocked key after inactivity; default five minutes.</summary>
    public TimeSpan IdleTimeout { get; init; } = TimeSpan.FromMinutes(5);
    /// <summary>Open the existing database read-only; mutations then fail.</summary>
    public bool ReadOnly { get; init; }
    /// <summary>SQLite busy timeout in seconds, bounded to 1–30.</summary>
    public int BusyTimeoutSeconds { get; init; } = 5;
    internal int? MaximumPagesForTesting { get; init; }
    internal void Validate()
    {
        ArgumentNullException.ThrowIfNull(Kdf);
        Kdf.Validate();
        if (IdleTimeout < TimeSpan.FromMilliseconds(100) || IdleTimeout > TimeSpan.FromDays(1))
            throw new ArgumentOutOfRangeException(nameof(IdleTimeout));
        if (BusyTimeoutSeconds is < 1 or > 30) throw new ArgumentOutOfRangeException(nameof(BusyTimeoutSeconds));
    }
}

/// <summary>Vault lifecycle/storage failures, independent of WebAuthn RP failures.</summary>
public enum VaultError
{
    /// <summary>The vault is locked.</summary>
    Locked,
    /// <summary>The password could not authenticate the vault.</summary>
    AuthenticationFailed,
    /// <summary>The session ended or another process changed the vault header.</summary>
    SessionChanged,
    /// <summary>The file, header or encrypted record is invalid.</summary>
    InvalidFormat,
    /// <summary>A password retry must wait for the local backoff.</summary>
    RateLimited,
    /// <summary>An older vault must be explicitly upgraded before a new-format mutation.</summary>
    UpgradeRequired,
    /// <summary>An import conflicts with a different existing credential or account binding.</summary>
    BackupConflict,
    /// <summary>A complete backup file was published, but recording backup state failed. Do not overwrite the file.</summary>
    BackupStateNotRecorded
}

/// <summary>A controlled vault error. Messages do not include passwords or key material.</summary>
public sealed class VaultException(VaultError error, string message) : Exception(message)
{
    /// <summary>The error category.</summary>
    public VaultError Error { get; } = error;
}
