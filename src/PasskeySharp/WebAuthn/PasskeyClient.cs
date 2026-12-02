using System.Security.Cryptography;
using System.Text.Json;
using PasskeySharp.Core;

namespace PasskeySharp.WebAuthn;

/// <summary>
/// High-level SDK for standard WebAuthn options JSON. Owns protocol encoding, never website HTTP/session management.
/// The caller owns/disposes the store and supplies trustworthy client context and real local user interaction.
/// </summary>
public sealed class PasskeyClient
{
    private readonly SoftwareAuthenticator _authenticator;
    private readonly IClientContextProvider _contextProvider;
    private readonly bool _allowHttpLocalhost;
    private readonly TimeSpan _maximumOperationTime;

    /// <summary>Creates the high-level SDK using caller-owned storage and trusted context. Missing interaction defaults to denial.</summary>
    public PasskeyClient(ICredentialStore store, IClientContextProvider contextProvider,
        IUserInteraction? interaction = null, PasskeyClientOptions? options = null)
    {
        _authenticator = new SoftwareAuthenticator(store, interaction);
        _contextProvider = contextProvider ?? throw new ArgumentNullException(nameof(contextProvider));
        _allowHttpLocalhost = options?.AllowHttpLocalhost ?? false;
        _maximumOperationTime = options?.MaximumOperationTime ?? TimeSpan.FromMinutes(1);
        if (_maximumOperationTime <= TimeSpan.Zero || _maximumOperationTime > TimeSpan.FromMinutes(2))
            throw new ArgumentOutOfRangeException(nameof(options), "Operation time must be positive and no more than two minutes.");
    }

    /// <summary>Parses standard creation options (or a publicKey envelope), authorizes, saves and returns a complete response.</summary>
    /// <remarks>
    /// An omitted attestation preference, none, or direct is accepted. The authenticator always returns
    /// the none format with an empty attestation statement and zero AAGUID; RP policy must accept none.
    /// </remarks>
    public async Task<WebAuthnRegistrationResponse> RegisterAsync(string optionsJson, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var options = OptionsParser.Registration(optionsJson);
        using var deadline = Deadline(options.Timeout, cancellationToken);
        var token = deadline.Token;
        var context = await ContextAsync(token).ConfigureAwait(false);
        var (origin, rpId) = OriginPolicy.Validate(context, options.RpId, _allowHttpLocalhost);
        var clientData = ClientData("webauthn.create", options.Challenge, origin);
        var request = new MakeCredentialRequest(rpId, options.RpName, options.User, SHA256.HashData(clientData), origin,
            options.Algorithms, options.ExcludeIds, options.Verification);
        var result = await _authenticator.MakeCredentialAsync(request, token).ConfigureAwait(false);
        token.ThrowIfCancellationRequested();
        return new WebAuthnRegistrationResponse(result, clientData, options.CredProps);
    }

    /// <summary>Parses request options, selects an authorized stored credential and returns a complete assertion response.</summary>
    public async Task<WebAuthnAuthenticationResponse> AuthenticateAsync(string optionsJson, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var options = OptionsParser.Authentication(optionsJson);
        using var deadline = Deadline(options.Timeout, cancellationToken);
        var token = deadline.Token;
        var context = await ContextAsync(token).ConfigureAwait(false);
        var (origin, rpId) = OriginPolicy.Validate(context, options.RpId, _allowHttpLocalhost);
        var clientData = ClientData("webauthn.get", options.Challenge, origin);
        var request = new GetAssertionRequest(rpId, SHA256.HashData(clientData), origin, options.AllowIds, options.Verification);
        var result = await _authenticator.GetAssertionAsync(request, token).ConfigureAwait(false);
        token.ThrowIfCancellationRequested();
        return new WebAuthnAuthenticationResponse(result, clientData);
    }

    private async Task<ClientContext> ContextAsync(CancellationToken token)
    {
        var context = await _contextProvider.GetContextAsync(token).AsTask().WaitAsync(token).ConfigureAwait(false);
        token.ThrowIfCancellationRequested();
        return context;
    }

    private CancellationTokenSource Deadline(double? requestedMilliseconds, CancellationToken cancellationToken)
    {
        var milliseconds = Math.Min(_maximumOperationTime.TotalMilliseconds,
            Math.Max(1, requestedMilliseconds ?? _maximumOperationTime.TotalMilliseconds));
        var source = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        source.CancelAfter(TimeSpan.FromMilliseconds(milliseconds));
        return source;
    }

    private static byte[] ClientData(string type, string challenge, string origin)
        => JsonSerializer.SerializeToUtf8Bytes(new { type, challenge, origin, crossOrigin = false });
}
