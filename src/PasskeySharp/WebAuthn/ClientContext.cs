namespace PasskeySharp.WebAuthn;

/// <summary>Host-authenticated context, not a field supplied by the remote options JSON.</summary>
/// <param name="Origin">A trusted host's HTTPS origin, not an untrusted options property.</param>
/// <param name="CrossOrigin">Whether ancestors have another origin; unsupported in this preview.</param>
/// <param name="TopOrigin">Top-level origin, unsupported in this preview.</param>
public sealed record ClientContext(string Origin, bool CrossOrigin = false, string? TopOrigin = null);

/// <summary>Supplies host-authenticated context independently of the website options JSON.</summary>
public interface IClientContextProvider
{
    /// <summary>Obtains context for one operation. Return asynchronously and honor cancellation; do not block synchronously.</summary>
    ValueTask<ClientContext> GetContextAsync(CancellationToken cancellationToken);
}

/// <summary>For a trusted host that knows the origin of its own legitimate website session.</summary>
public sealed class FixedClientContextProvider(string origin) : IClientContextProvider
{
    private readonly ClientContext _context = new(origin ?? throw new ArgumentNullException(nameof(origin)));
    /// <inheritdoc/>
    public ValueTask<ClientContext> GetContextAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        return ValueTask.FromResult(_context);
    }
}

/// <summary>Host policy, frozen by the client's constructor; not deserialized from website options.</summary>
public sealed class PasskeyClientOptions
{
    /// <summary>Explicitly permits HTTP for the exact localhost hostname in development; false by default.</summary>
    public bool AllowHttpLocalhost { get; init; }
    /// <summary>Cooperative operation deadline, default 60 seconds and at most 120 seconds. Custom host callbacks/stores must honor cancellation.</summary>
    public TimeSpan MaximumOperationTime { get; init; } = TimeSpan.FromMinutes(1);
}
