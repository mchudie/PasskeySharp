using PasskeySharp.Core;

namespace PasskeySharp.Storage.Sqlite;

/// <summary>Combines host consent/account selection with a fresh vault-password proof for each preferred/required UV ceremony.</summary>
public sealed class VaultUserInteraction : IUserInteraction
{
    private readonly SqliteCredentialStore _vault;
    private readonly IUserInteraction _consent;
    private readonly Func<UserInteractionRequest, CancellationToken, ValueTask<char[]?>> _passwordPrompt;

    /// <summary>The prompt transfers ownership of its char array; this adapter clears it after checking. Null means cancellation.</summary>
    public VaultUserInteraction(SqliteCredentialStore vault, IUserInteraction consent,
        Func<UserInteractionRequest, CancellationToken, ValueTask<char[]?>> passwordPrompt)
    {
        _vault = vault ?? throw new ArgumentNullException(nameof(vault));
        _consent = consent ?? throw new ArgumentNullException(nameof(consent));
        _passwordPrompt = passwordPrompt ?? throw new ArgumentNullException(nameof(passwordPrompt));
    }

    /// <inheritdoc/>
    public async ValueTask<UserInteractionResult> AuthorizeAsync(UserInteractionRequest request, CancellationToken cancellationToken)
    {
        var result = await _consent.AuthorizeAsync(request, cancellationToken).ConfigureAwait(false);
        if (result.OperationId != request.OperationId || !result.Consent || !result.UserPresent)
            return result with { UserVerified = false };
        if (request.UserVerification == UserVerificationRequirement.Discouraged)
            return result with { UserVerified = false };
        var password = await _passwordPrompt(request, cancellationToken).ConfigureAwait(false);
        if (password is null) return result with { Consent = false, UserVerified = false };
        try
        {
            var verified = await _vault.VerifyPasswordAsync(password, cancellationToken).ConfigureAwait(false);
            return result with { Consent = verified, UserVerified = verified };
        }
        finally { Array.Clear(password); }
    }
}
