namespace PasskeySharp.Core;

/// <summary>Stable failure categories; callers must not infer credential existence from UI-visible errors.</summary>
public enum PasskeyError
{
    /// <summary>Malformed input or a documented resource limit was exceeded.</summary>
    InvalidRequest = 0,
    /// <summary>No explicitly offered algorithm is implemented.</summary>
    UnsupportedAlgorithm = 1,
    /// <summary>A requested feature is outside this preview's supported profile.</summary>
    UnsupportedFeature = 2,
    /// <summary>Origin or RP ID failed client policy validation.</summary>
    InvalidOrigin = 3,
    /// <summary>Consent, presence, verification or account selection did not authorize the operation.</summary>
    NotAllowed = 4,
    /// <summary>After a presence gesture, an excluded same-RP credential was found.</summary>
    CredentialExcluded = 5,
    /// <summary>After the applicable interaction, no scoped candidate was found.</summary>
    NoCredentials = 6,
    /// <summary>The selected credential no longer matches the authorized snapshot.</summary>
    CredentialChanged = 7,
    /// <summary>The credential source is invalid or inconsistent.</summary>
    InvalidCredential = 8
}

/// <summary>A protocol or policy failure. Cancellation uses OperationCanceledException instead.</summary>
public sealed class PasskeyException(PasskeyError error, string message) : Exception(message)
{
    /// <summary>A machine-readable failure category; do not expose existence-sensitive distinctions to unauthenticated callers.</summary>
    public PasskeyError Error { get; } = error;
}
