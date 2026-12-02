using System.Collections.ObjectModel;

namespace PasskeySharp.Core;

/// <summary>The RP's preference for local identity verification; this is not evidence that verification occurred.</summary>
public enum UserVerificationRequirement
{
    /// <summary>Verification is not preferred. A host may still perform it.</summary>
    Discouraged,
    /// <summary>Perform verification when the trusted host can provide it.</summary>
    Preferred,
    /// <summary>Reject the operation unless the host actually verifies the user.</summary>
    Required
}
/// <summary>The operation being presented by a trusted local host.</summary>
public enum CeremonyKind
{
    /// <summary>Create a new credential.</summary>
    Registration,
    /// <summary>Use an existing credential.</summary>
    Authentication,
    /// <summary>Obtain presence before disclosing that an excluded credential exists.</summary>
    ExcludedCredential,
    /// <summary>Obtain consent before disclosing that no credential is available.</summary>
    NoCredentials
}

/// <summary>Immutable RP user data. UserHandle is opaque, never a user name.</summary>
public sealed class PasskeyUser
{
    private readonly byte[] _handle;
    /// <summary>Copies a 1–64 byte user handle and validates bounded display text.</summary>
    public PasskeyUser(ReadOnlySpan<byte> userHandle, string name, string displayName)
    {
        if (userHandle.Length is < 1 or > 64)
            throw new PasskeyException(PasskeyError.InvalidRequest, "User handle must contain 1 to 64 bytes.");
        Validation.DisplayText(name);
        Validation.DisplayText(displayName);
        _handle = userHandle.ToArray();
        Name = name;
        DisplayName = displayName;
    }

    /// <summary>A copy of the RP-assigned opaque user handle.</summary>
    public byte[] UserHandle => (byte[])_handle.Clone();
    /// <summary>Untrusted RP-provided display text, never an authorization identifier.</summary>
    public string Name { get; }
    /// <summary>Untrusted human-readable account label.</summary>
    public string DisplayName { get; }
}

/// <summary>Non-secret credential metadata returned to the trusted host, never to an unauthenticated remote caller.</summary>
public sealed class CredentialInfo
{
    /// <summary>Describes a credential for a trusted store; this does not create a key.</summary>
    public CredentialInfo(string id, string rpId, PasskeyUser user, bool discoverable = true)
        : this(id, rpId, user, discoverable, PasskeyAlgorithms.Es256, false) { }

    /// <summary>Describes an existing supported credential, including its immutable algorithm and current backup state.</summary>
    public CredentialInfo(string id, string rpId, PasskeyUser user, bool discoverable, int algorithm, bool backupState)
    {
        Validation.CredentialId(id);
        Validation.RpId(rpId);
        ArgumentNullException.ThrowIfNull(user);
        if (!PasskeyAlgorithms.IsSupported(algorithm)) throw new PasskeyException(PasskeyError.UnsupportedAlgorithm, "Unsupported credential algorithm.");
        Id = id;
        RpId = rpId;
        User = user;
        Discoverable = discoverable;
        Algorithm = algorithm;
        BackupState = backupState;
    }

    /// <summary>The canonical unpadded base64url credential identifier.</summary>
    public string Id { get; }
    /// <summary>The canonical ASCII relying-party identifier.</summary>
    public string RpId { get; }
    /// <summary>The RP-assigned user and display metadata.</summary>
    public PasskeyUser User { get; }
    /// <summary>Whether the credential may be selected without an allow list.</summary>
    public bool Discoverable { get; }
    /// <summary>The immutable negotiated COSE algorithm.</summary>
    public int Algorithm { get; }
    /// <summary>The software credential's fixed backup-eligible policy; not a claim that a backup exists.</summary>
    public bool BackupEligible => true;
    /// <summary>Whether the managing store has recorded a completed backup or restoration.</summary>
    public bool BackupState { get; }
}

/// <summary>The operation shown to a trusted interaction provider. Candidates contain no private keys.</summary>
public sealed class UserInteractionRequest
{
    internal UserInteractionRequest(CeremonyKind kind, string rpId, string rpName, string origin,
        UserVerificationRequirement userVerification, PasskeyUser? user, IEnumerable<CredentialInfo> candidates)
    {
        OperationId = Guid.NewGuid();
        Kind = kind;
        RpId = rpId;
        RpName = rpName;
        ClientOrigin = origin;
        UserVerification = userVerification;
        User = user;
        Candidates = Array.AsReadOnly(candidates.ToArray());
    }

    /// <summary>A fresh correlation identifier that the interaction result must echo.</summary>
    public Guid OperationId { get; }
    /// <summary>The purpose of this prompt.</summary>
    public CeremonyKind Kind { get; }
    /// <summary>The canonical ASCII relying-party identifier.</summary>
    public string RpId { get; }
    /// <summary>Untrusted RP display text. Show RpId prominently alongside it.</summary>
    public string RpName { get; }
    /// <summary>The host/client-provided origin shown to the user; the authenticator does not authenticate it.</summary>
    public string ClientOrigin { get; }
    /// <summary>The complete effective verification preference, including preferred versus discouraged.</summary>
    public UserVerificationRequirement UserVerification { get; }
    /// <summary>Whether successful identity verification is mandatory for this operation.</summary>
    public bool RequireUserVerification => UserVerification == UserVerificationRequirement.Required;
    /// <summary>The account being registered, or null during account selection.</summary>
    public PasskeyUser? User { get; }
    /// <summary>A read-only snapshot for the trusted local UI, containing no private keys.</summary>
    public ReadOnlyCollection<CredentialInfo> Candidates { get; }
}

/// <summary>Actual results of a trusted local interaction, bound to exactly one operation.</summary>
/// <param name="OperationId">The identifier of the exact request being approved.</param>
/// <param name="Consent">Whether the user consented to this operation.</param>
/// <param name="UserPresent">Whether a real user-presence test completed.</param>
/// <param name="UserVerified">Whether local identity verification actually completed.</param>
/// <param name="SelectedCredentialId">A presented credential ID; mandatory when multiple candidates are available.</param>
public sealed record UserInteractionResult(Guid OperationId, bool Consent, bool UserPresent,
    bool UserVerified, string? SelectedCredentialId = null);

/// <summary>The host must obtain real consent/presence/verification, not echo requested flags.</summary>
public interface IUserInteraction
{
    /// <summary>Collects actual consent, presence and optional verification for the immutable request.</summary>
    /// <remarks>Return promptly with asynchronous work; synchronous blocking cannot be forcibly timed out. Honor cancellation and release pending UI/input ownership.</remarks>
    ValueTask<UserInteractionResult> AuthorizeAsync(UserInteractionRequest request, CancellationToken cancellationToken);
}

/// <summary>Safe default when no interaction provider was supplied.</summary>
public sealed class DenyUserInteraction : IUserInteraction
{
    /// <summary>The shared provider that always denies.</summary>
    public static DenyUserInteraction Instance { get; } = new();
    private DenyUserInteraction() { }
    /// <inheritdoc/>
    public ValueTask<UserInteractionResult> AuthorizeAsync(UserInteractionRequest request, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        return ValueTask.FromResult(new UserInteractionResult(request.OperationId, false, false, false));
    }
}

/// <summary>Convenient adapter for a host-owned UI or verification function. No automatic approval is supplied.</summary>
public sealed class CallbackUserInteraction(
    Func<UserInteractionRequest, CancellationToken, ValueTask<UserInteractionResult>> callback) : IUserInteraction
{
    private readonly Func<UserInteractionRequest, CancellationToken, ValueTask<UserInteractionResult>> _callback =
        callback ?? throw new ArgumentNullException(nameof(callback));

    /// <inheritdoc/>
    public ValueTask<UserInteractionResult> AuthorizeAsync(UserInteractionRequest request, CancellationToken cancellationToken)
        => _callback(request, cancellationToken);
}

/// <summary>
/// Store contract for a trusted host. Returned sources are owned/disposed by the reader.
/// Save must copy its source, atomically enforce excludes and replace the same RP/user's discoverable credential.
/// No method may retain caller-owned buffers. Cancellation before commit must leave the store unchanged.
/// </summary>
public interface ICredentialStore
{
    /// <summary>Returns metadata scoped to the RP; return an empty list when no records exist.</summary>
    ValueTask<IReadOnlyList<CredentialInfo>> FindAsync(string rpId, CancellationToken cancellationToken);
    /// <summary>Returns an owned disposable snapshot matching both RP and ID, or null if unavailable.</summary>
    ValueTask<CredentialSource?> ReadAsync(string rpId, string credentialId, CancellationToken cancellationToken);
    /// <summary>Copies and atomically saves the source, rechecks excluded IDs, and replaces the same RP/user's discoverable record.</summary>
    ValueTask SaveAsync(CredentialSource credential, IReadOnlyList<string> excludedCredentialIds, CancellationToken cancellationToken);
}
