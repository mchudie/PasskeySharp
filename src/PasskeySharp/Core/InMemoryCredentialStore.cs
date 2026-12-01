namespace PasskeySharp.Core;

/// <summary>
/// Thread-safe, process-local store. Dispose clears owned private-key buffers.
/// It is not persistent or encrypted storage and cannot survive process restart.
/// </summary>
public sealed class InMemoryCredentialStore : ICredentialStore, IDisposable
{
    private readonly object _gate = new();
    private readonly Dictionary<string, CredentialSource> _credentials = new(StringComparer.Ordinal);
    private bool _disposed;

    /// <inheritdoc/>
    public ValueTask<IReadOnlyList<CredentialInfo>> FindAsync(string rpId, CancellationToken cancellationToken = default)
    {
        Validation.RpId(rpId);
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            cancellationToken.ThrowIfCancellationRequested();
            IReadOnlyList<CredentialInfo> result = Array.AsReadOnly(_credentials.Values
                .Where(c => c.Info.RpId == rpId).Select(c => c.Info).ToArray());
            return ValueTask.FromResult(result);
        }
    }

    /// <inheritdoc/>
    public ValueTask<CredentialSource?> ReadAsync(string rpId, string credentialId, CancellationToken cancellationToken = default)
    {
        Validation.RpId(rpId);
        Validation.CredentialId(credentialId);
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            cancellationToken.ThrowIfCancellationRequested();
            return ValueTask.FromResult(_credentials.TryGetValue(credentialId, out var source) && source.Info.RpId == rpId
                ? source.Copy() : null);
        }
    }

    /// <inheritdoc/>
    public ValueTask SaveAsync(CredentialSource credential, IReadOnlyList<string> excludedCredentialIds,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(credential);
        var excludes = Validation.CredentialIds(excludedCredentialIds);
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            cancellationToken.ThrowIfCancellationRequested();
            var info = credential.Info;
            if (_credentials.Values.Any(c => c.Info.RpId == info.RpId && excludes.Contains(c.Info.Id)))
                throw new PasskeyException(PasskeyError.CredentialExcluded, "A credential is excluded.");
            if (_credentials.ContainsKey(info.Id))
                throw new PasskeyException(PasskeyError.InvalidCredential, "Credential ID already exists.");

            // Build the replacement before changing anything. No UI or asynchronous work occurs in this critical section.
            var copy = credential.Copy();
            try
            {
                var oldIds = info.Discoverable ? _credentials.Values
                    .Where(c => c.Info.Discoverable && c.Info.RpId == info.RpId
                        && c.Info.User.UserHandle.AsSpan().SequenceEqual(info.User.UserHandle))
                    .Select(c => c.Info.Id).ToArray() : [];
                if (_credentials.Values.Count(c => c.Info.RpId == info.RpId) - oldIds.Length >= Validation.MaximumCredentialsPerRp)
                    throw new PasskeyException(PasskeyError.InvalidRequest, "The per-RP credential capacity has been reached.");
                cancellationToken.ThrowIfCancellationRequested();
                _credentials.Add(info.Id, copy);
                foreach (var oldId in oldIds)
                {
                    _credentials.Remove(oldId, out var old);
                    old!.Dispose();
                }
            }
            catch
            {
                if (!_credentials.ContainsKey(info.Id)) copy.Dispose();
                throw;
            }
            return ValueTask.CompletedTask;
        }
    }

    /// <summary>Clears every private-key buffer owned by this store and rejects further access.</summary>
    public void Dispose()
    {
        lock (_gate)
        {
            if (_disposed) return;
            _disposed = true;
            foreach (var source in _credentials.Values) source.Dispose();
            _credentials.Clear();
        }
    }
}
