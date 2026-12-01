using System.Globalization;
using System.Net;
using Nager.PublicSuffix;
using Nager.PublicSuffix.DomainNormalizers;
using Nager.PublicSuffix.Models;
using Nager.PublicSuffix.RuleParsers;
using Nager.PublicSuffix.RuleProviders;
using PasskeySharp.Core;

namespace PasskeySharp.WebAuthn;

internal static class OriginPolicy
{
    private static readonly Lazy<DomainParser> Domains = new(() =>
    {
        using var stream = typeof(OriginPolicy).Assembly.GetManifestResourceStream("PasskeySharp.WebAuthn.Data.public_suffix_list.dat")
            ?? throw new InvalidOperationException("Embedded public suffix list is missing.");
        using var reader = new StreamReader(stream);
        var rules = new TldRuleParser(TldRuleDivisionFilter.All).ParseRules(reader.ReadToEnd());
        return new DomainParser(new StaticRuleProvider(rules), new IdnMappingDomainNormalizer());
    });

    internal static (string Origin, string RpId) Validate(ClientContext context, string? requestedRpId, bool allowHttpLocalhost)
    {
        if (context is null || context.CrossOrigin || context.TopOrigin is not null)
            throw new PasskeyException(PasskeyError.UnsupportedFeature, "Cross-origin and top-origin contexts are not supported.");
        var raw = context.Origin;
        if (string.IsNullOrEmpty(raw) || raw.Length > 2048 || raw.Any(c => char.IsWhiteSpace(c) || char.IsControl(c))
            || raw.Contains('\\') || raw.Contains('%') || !HasOriginShape(raw)
            || !Uri.TryCreate(raw, UriKind.Absolute, out var uri)
            || uri.UserInfo.Length != 0 || uri.AbsolutePath != "/" || uri.Query.Length != 0 || uri.Fragment.Length != 0
            || uri.HostNameType != UriHostNameType.Dns)
            throw InvalidOrigin();
        var host = NormalizeDomain(uri.IdnHost);
        if (uri.Scheme != "https" && !(allowHttpLocalhost && uri.Scheme == "http" && host == "localhost"))
            throw InvalidOrigin();
        var rpId = requestedRpId is null ? host : NormalizeDomain(requestedRpId);

        if (host == "localhost")
        {
            if (rpId != host) throw InvalidOrigin();
        }
        else
        {
            var rpDomain = Domains.Value.Parse(rpId);
            var originDomain = Domains.Value.Parse(host);
            // Require a known registrable boundary, including PRIVATE, wildcard and exception rules.
            if (string.IsNullOrEmpty(rpDomain?.RegistrableDomain) || string.IsNullOrEmpty(originDomain?.RegistrableDomain)
                || rpDomain.RegistrableDomain != originDomain.RegistrableDomain
                || (host != rpId && !host.EndsWith("." + rpId, StringComparison.Ordinal)))
                throw InvalidOrigin();
        }
        var origin = uri.Scheme + "://" + host + (uri.IsDefaultPort ? "" : ":" + uri.Port.ToString(CultureInfo.InvariantCulture));
        return (origin, rpId);
    }

    private static string NormalizeDomain(string domain)
    {
        if (string.IsNullOrEmpty(domain) || domain.Any(char.IsWhiteSpace) || domain.EndsWith('.')
            || domain.IndexOfAny(['/', '\\', ':', '@', '?', '#', '%']) >= 0)
            throw InvalidOrigin();
        string ascii;
        try { ascii = new IdnMapping { UseStd3AsciiRules = true }.GetAscii(domain).ToLowerInvariant(); }
        catch (ArgumentException) { throw InvalidOrigin(); }
        if (ascii.Length > 253 || IPAddress.TryParse(ascii, out _)
            || ascii.Split('.').Any(label => label.Length is < 1 or > 63 || label[0] == '-' || label[^1] == '-'
                || label.Any(c => !char.IsAsciiLetterOrDigit(c) && c != '-')))
            throw InvalidOrigin();
        return ascii;
    }

    private static PasskeyException InvalidOrigin() => new(PasskeyError.InvalidOrigin, "Origin and RP ID do not meet the trusted client policy.");

    private static bool HasOriginShape(string raw)
    {
        // Uri canonicalizes dot segments and empty userinfo. Check the original spelling before that information is lost.
        var separator = raw.IndexOf("://", StringComparison.Ordinal);
        if (separator < 1) return false;
        var authority = raw.AsSpan(separator + 3);
        if (authority.EndsWith("/")) authority = authority[..^1];
        return !authority.IsEmpty && authority.IndexOfAny("/?#@") < 0;
    }
}
