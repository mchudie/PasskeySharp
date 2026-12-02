namespace PasskeySharp.Core;

/// <summary>
/// In-process software authenticator. The host/client is trusted to provide an authentic clientDataHash and context.
/// No HTTP, browser, database, OS authenticator or private-key export is involved.
/// </summary>
public sealed class SoftwareAuthenticator
{
    private readonly ICredentialStore _store;
    private readonly IUserInteraction _interaction;

    /// <summary>Creates an authenticator using caller-owned storage and a trusted interaction provider; omission denies all operations.</summary>
    public SoftwareAuthenticator(ICredentialStore store, IUserInteraction? interaction = null)
    {
        _store = store ?? throw new ArgumentNullException(nameof(store));
        _interaction = interaction ?? DenyUserInteraction.Instance;
    }

    /// <summary>Creates and saves a supported credential after consent. No successful response is returned before save completes.</summary>
    public async Task<RegistrationResult> MakeCredentialAsync(MakeCredentialRequest request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        cancellationToken.ThrowIfCancellationRequested();
        using var operation = new StoreOperation(_store, cancellationToken);
        cancellationToken = operation.Token;
        var algorithm = request.Algorithms.FirstOrDefault(PasskeyAlgorithms.IsSupported);
        if (!PasskeyAlgorithms.IsSupported(algorithm))
            throw new PasskeyException(PasskeyError.UnsupportedAlgorithm, "No offered algorithm is supported.");

        var existing = await FindScopedAsync(operation.Store, request.RpId, cancellationToken).ConfigureAwait(false);
        var excluded = existing.Any(c => request.ExcludeCredentialIds.Contains(c.Id));
        var prompt = new UserInteractionRequest(excluded ? CeremonyKind.ExcludedCredential : CeremonyKind.Registration,
            request.RpId, request.RpName, request.ClientOrigin,
            excluded ? UserVerificationRequirement.Discouraged : request.UserVerification, request.User, []);
        var authorization = await AuthorizeAsync(prompt, cancellationToken).ConfigureAwait(false);
        operation.ThrowIfCancellationRequested();
        if (excluded)
            throw new PasskeyException(PasskeyError.CredentialExcluded, "A credential is excluded.");

        cancellationToken.ThrowIfCancellationRequested();
        using var source = CredentialSource.Generate(request.RpId, request.User, algorithm: algorithm);
        var data = AuthenticatorEncoding.AuthenticatorData(request.RpId, authorization.UserVerified, source.Info.Id, source.CosePublicKey);
        var result = new RegistrationResult(source.Info.Id, AuthenticatorEncoding.NoneAttestation(data), data, source.PublicKeySpki, algorithm);
        cancellationToken.ThrowIfCancellationRequested();
        // Save copies the source and atomically rechecks excludes against concurrent registrations.
        await operation.Store.SaveAsync(source, request.ExcludeCredentialIds, cancellationToken).ConfigureAwait(false);
        operation.ThrowIfCancellationRequested();
        return result;
    }

    /// <summary>Selects an authorized scoped credential and signs authenticator data plus the supplied client-data hash.</summary>
    public async Task<AssertionResult> GetAssertionAsync(GetAssertionRequest request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        cancellationToken.ThrowIfCancellationRequested();
        using var operation = new StoreOperation(_store, cancellationToken);
        cancellationToken = operation.Token;
        var candidates = (await FindScopedAsync(operation.Store, request.RpId, cancellationToken).ConfigureAwait(false))
            .Where(c => request.AllowCredentialIds.Count == 0
                ? c.Discoverable : request.AllowCredentialIds.Contains(c.Id)).ToArray();
        var prompt = new UserInteractionRequest(candidates.Length == 0 ? CeremonyKind.NoCredentials : CeremonyKind.Authentication,
            request.RpId, request.RpId, request.ClientOrigin,
            request.UserVerification, null, candidates);
        var authorization = await AuthorizeAsync(prompt, cancellationToken).ConfigureAwait(false);
        operation.ThrowIfCancellationRequested();
        if (candidates.Length == 0)
            throw new PasskeyException(PasskeyError.NoCredentials, "No applicable credential.");

        var selectedId = authorization.SelectedCredentialId ?? (candidates.Length == 1 ? candidates[0].Id : null);
        var selected = candidates.SingleOrDefault(c => c.Id == selectedId)
            ?? throw new PasskeyException(PasskeyError.NotAllowed, "A presented account must be selected.");
        using var source = await operation.Store.ReadAsync(request.RpId, selected.Id, cancellationToken).ConfigureAwait(false);
        operation.ThrowIfCancellationRequested();
        if (source is null || !SameCredential(source.Info, selected)
            || source.Info.RpId != request.RpId
            || (request.AllowCredentialIds.Count == 0 && !source.Info.Discoverable))
            throw new PasskeyException(PasskeyError.CredentialChanged, "Credential changed during authorization.");

        var data = AuthenticatorEncoding.AuthenticatorData(request.RpId, authorization.UserVerified, backedUp: source.Info.BackupState);
        var message = new byte[data.Length + 32];
        data.CopyTo(message, 0);
        request.ClientDataHash.CopyTo(message, data.Length);
        var signature = source.Sign(message);
        operation.ThrowIfCancellationRequested();
        return new AssertionResult(source.Info.Id, data, signature, source.Info.User.UserHandle);
    }

    private static async Task<CredentialInfo[]> FindScopedAsync(ICredentialStore store, string rpId, CancellationToken cancellationToken)
    {
        var found = await store.FindAsync(rpId, cancellationToken).ConfigureAwait(false);
        cancellationToken.ThrowIfCancellationRequested();
        if (found.Count > Validation.MaximumCredentialsPerRp)
            throw new PasskeyException(PasskeyError.InvalidRequest, "Too many credential candidates.");
        // Never rely on a store adapter to enforce RP scoping on its own.
        return found.Where(c => c.RpId == rpId).DistinctBy(c => c.Id).ToArray();
    }

    private async Task<UserInteractionResult> AuthorizeAsync(UserInteractionRequest request, CancellationToken cancellationToken)
    {
        var result = await _interaction.AuthorizeAsync(request, cancellationToken).AsTask()
            .WaitAsync(cancellationToken).ConfigureAwait(false);
        cancellationToken.ThrowIfCancellationRequested();
        if (result is null || result.OperationId != request.OperationId || !result.Consent || !result.UserPresent
            || (request.RequireUserVerification && !result.UserVerified))
            throw new PasskeyException(PasskeyError.NotAllowed, "User authorization requirements were not met.");
        return result;
    }

    private static bool SameCredential(CredentialInfo left, CredentialInfo right)
        => left.Id == right.Id && left.RpId == right.RpId && left.Discoverable == right.Discoverable
            && left.Algorithm == right.Algorithm && left.BackupEligible == right.BackupEligible && left.BackupState == right.BackupState
            && left.User.Name == right.User.Name && left.User.DisplayName == right.User.DisplayName
            && left.User.UserHandle.AsSpan().SequenceEqual(right.User.UserHandle);
}
