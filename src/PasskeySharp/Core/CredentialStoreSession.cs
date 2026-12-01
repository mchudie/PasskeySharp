namespace PasskeySharp.Core;

/// <summary>Optional store capability that binds a ceremony to the currently unlocked vault session.</summary>
public interface ICredentialStoreSessionProvider
{
    /// <summary>Returns a store view that must reject reads/writes after the captured session ends.</summary>
    CredentialStoreSession OpenSession();
}

/// <summary>A non-owning store view and invalidation token. The provider owns the vault and its keys.</summary>
public sealed class CredentialStoreSession
{
    /// <summary>Creates an operation view. The view must enforce its session identity atomically inside store operations.</summary>
    public CredentialStoreSession(ICredentialStore store, CancellationToken invalidationToken)
    {
        Store = store ?? throw new ArgumentNullException(nameof(store));
        InvalidationToken = invalidationToken;
    }
    /// <summary>Session-bound metadata, read and save operations.</summary>
    public ICredentialStore Store { get; }
    /// <summary>Cancelled on lock, disposal or session invalidation.</summary>
    public CancellationToken InvalidationToken { get; }
}

internal sealed class StoreOperation : IDisposable
{
    private readonly CredentialStoreSession _session;
    private readonly CancellationTokenSource _linked;
    internal StoreOperation(ICredentialStore store, CancellationToken token)
    {
        _session = store is ICredentialStoreSessionProvider provider
            ? provider.OpenSession() : new CredentialStoreSession(store, CancellationToken.None);
        _linked = CancellationTokenSource.CreateLinkedTokenSource(token, _session.InvalidationToken);
    }
    internal ICredentialStore Store => _session.Store;
    internal CancellationToken Token => _linked.Token;
    internal void ThrowIfCancellationRequested()
    {
        _session.InvalidationToken.ThrowIfCancellationRequested();
        Token.ThrowIfCancellationRequested();
    }
    public void Dispose() => _linked.Dispose();
}
