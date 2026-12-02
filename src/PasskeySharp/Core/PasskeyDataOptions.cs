namespace PasskeySharp.Core;

/// <summary>The explicitly selected representation of a complete credential.</summary>
public enum PasskeyDataProtection
{
    /// <summary>Encoded plaintext, including the private key. Requires no unlock material.</summary>
    Unencrypted,
    /// <summary>Argon2id and AES-256-GCM; requires a password.</summary>
    Password,
    /// <summary>HKDF-SHA256 and AES-256-GCM; requires a 32-byte high-entropy key.</summary>
    ExternalKey
}

/// <summary>Argon2id v1.3 costs authenticated in a password-protected PasskeyData package.</summary>
public sealed record PasskeyDataPasswordOptions
{
    /// <summary>Memory in KiB. Default 65536; supported range 65536–262144.</summary>
    public int MemoryKiB { get; init; } = 65_536;
    /// <summary>Passes. Default 3; supported range 3–10.</summary>
    public int Iterations { get; init; } = 3;
    /// <summary>Parallel lanes. Default 4; supported range 1–4.</summary>
    public int Parallelism { get; init; } = 4;

    internal void Validate()
    {
        if (MemoryKiB is < 65_536 or > 262_144 || Iterations is < 3 or > 10 || Parallelism is < 1 or > 4)
            throw new PasskeyDataException(PasskeyDataError.ResourceLimitExceeded, "Unsupported or excessive password derivation cost.");
    }
}

/// <summary>Failures decoding or protecting a portable credential; messages never contain input data.</summary>
public enum PasskeyDataError
{
    /// <summary>The encoding, fields or key material are invalid.</summary>
    InvalidData,
    /// <summary>The core or protection version is not supported. No fallback is attempted.</summary>
    UnsupportedVersion,
    /// <summary>The representation does not match the explicitly selected API.</summary>
    WrongProtection,
    /// <summary>The unlock material or authenticated package is incorrect.</summary>
    AuthenticationFailed,
    /// <summary>An input size or derivation cost exceeds supported bounds.</summary>
    ResourceLimitExceeded
}

/// <summary>A portable-credential failure. Cancellation uses OperationCanceledException.</summary>
public sealed class PasskeyDataException(PasskeyDataError error, string message) : Exception(message)
{
    /// <summary>The machine-readable category.</summary>
    public PasskeyDataError Error { get; } = error;
}
