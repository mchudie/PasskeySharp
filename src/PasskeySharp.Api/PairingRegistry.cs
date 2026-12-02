using System.Security.Cryptography;
using System.Text;

namespace PasskeySharp.Api;

internal sealed record PairingRecord(string Id, string Name, string Origin, string RpId, string[] Scopes, string TokenHash);
internal sealed record PairingFile(int Version, PairingRecord[] Applications);

internal sealed class PairedApplication(PairingRecord record) : IDisposable
{
    private readonly CancellationTokenSource _revoked = new();
    internal PairingRecord Record { get; } = record;
    internal CancellationToken Revoked => _revoked.Token;
    internal void Require(string scope)
    {
        if (Revoked.IsCancellationRequested) throw new ApiFault(401, "unauthorized");
        if (!Record.Scopes.Contains(scope, StringComparer.Ordinal)) throw new ApiFault(403, "scope_denied");
    }
    internal void Revoke() => _revoked.Cancel();
    public void Dispose() => _revoked.Dispose();
}

internal sealed class PairingRegistry : IDisposable
{
    private readonly object _gate = new();
    private readonly string _path;
    private readonly List<PairedApplication> _applications;

    internal PairingRegistry(string directory)
    {
        _path = Path.Combine(directory, "pairings.json");
        var bytes = File.ReadAllBytes(_path);
        if (bytes.Length > 131_072) throw new InvalidOperationException("Invalid pairing registry.");
        var file = ApiJson.Parse<PairingFile>(bytes);
        if (file.Version != 1 || file.Applications is null || file.Applications.Length > 32)
            throw new InvalidOperationException("Invalid pairing registry.");
        foreach (var record in file.Applications) Validate(record);
        if (file.Applications.Select(p => p.Id).Distinct(StringComparer.Ordinal).Count() != file.Applications.Length
            || file.Applications.Select(p => p.TokenHash).Distinct(StringComparer.Ordinal).Count() != file.Applications.Length)
            throw new InvalidOperationException("Invalid pairing registry.");
        _applications = file.Applications.Select(record => new PairedApplication(record)).ToList();
    }

    internal static void Initialize(string directory) => ServiceFiles.WriteJson(Path.Combine(directory, "pairings.json"), new PairingFile(1, []));

    internal (PairedApplication Application, string Token) Add(string name, string origin, string rpId, string[] scopes)
    {
        var token = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
        var record = new PairingRecord(Guid.NewGuid().ToString("N"), name, origin, rpId, scopes.ToArray(), Hash(token));
        Validate(record);
        lock (_gate)
        {
            if (_applications.Count(p => !p.Revoked.IsCancellationRequested) >= 32) throw new InvalidOperationException("Pairing capacity reached.");
            var active = _applications.Where(p => !p.Revoked.IsCancellationRequested).Select(p => p.Record).Append(record).ToArray();
            ServiceFiles.WriteJson(_path, new PairingFile(1, active));
            var application = new PairedApplication(record); _applications.Add(application);
            return (application, token);
        }
    }

    internal PairedApplication? Authenticate(string token)
    {
        if (token.Length != 64 || !token.All(Uri.IsHexDigit)) return null;
        var hash = Convert.FromHexString(Hash(token));
        lock (_gate)
            return _applications.FirstOrDefault(p => !p.Revoked.IsCancellationRequested
                && CryptographicOperations.FixedTimeEquals(hash, Convert.FromHexString(p.Record.TokenHash)));
    }

    internal bool Revoke(string id)
    {
        lock (_gate)
        {
            var app = _applications.SingleOrDefault(p => p.Record.Id == id && !p.Revoked.IsCancellationRequested);
            if (app is null) return false;
            ServiceFiles.WriteJson(_path, new PairingFile(1, _applications.Where(p => p != app && !p.Revoked.IsCancellationRequested).Select(p => p.Record).ToArray()));
            app.Revoke();
            return true;
        }
    }

    private static string Hash(string token) => Convert.ToHexString(SHA256.HashData(Encoding.ASCII.GetBytes(token)));

    private static void Validate(PairingRecord record)
    {
        if (record is null || !Guid.TryParseExact(record.Id, "N", out _) || string.IsNullOrWhiteSpace(record.Name) || record.Name.Length > 100
            || record.Name.Any(char.IsControl) || record.TokenHash is null || record.TokenHash.Length != 64 || !record.TokenHash.All(Uri.IsHexDigit)
            || record.Scopes is null || record.Scopes.Length is < 1 or > 9 || record.Scopes.Distinct(StringComparer.Ordinal).Count() != record.Scopes.Length
            || record.Scopes.Any(s => !ApiScopes.All.Contains(s, StringComparer.Ordinal)))
            throw new InvalidOperationException("Invalid application name, pairing identifier, or scopes.");
        if (!Uri.TryCreate(record.Origin, UriKind.Absolute, out var origin) || origin.Scheme != "https"
            || origin.HostNameType != UriHostNameType.Dns || origin.UserInfo.Length != 0 || origin.Query.Length != 0 || origin.Fragment.Length != 0
            || origin.GetLeftPart(UriPartial.Authority) != record.Origin
            || string.IsNullOrEmpty(record.RpId) || record.RpId.Length > 253 || record.RpId != record.RpId.ToLowerInvariant()
            || Uri.CheckHostName(record.RpId) != UriHostNameType.Dns || record.RpId.EndsWith('.') || record.RpId.Any(c => c > 127))
            throw new InvalidOperationException("Use a canonical HTTPS origin and an exact lowercase ASCII or punycode RP ID. The SDK also validates their domain relationship.");
        if (origin.IdnHost != record.RpId && !origin.IdnHost.EndsWith("." + record.RpId, StringComparison.Ordinal))
            throw new InvalidOperationException("The paired origin must be within the exact RP scope. The SDK also applies public-suffix validation.");
    }

    public void Dispose() { foreach (var app in _applications) app.Dispose(); }
}
