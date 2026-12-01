using System.Buffers.Text;
using System.Collections.ObjectModel;
using System.Text;

namespace PasskeySharp.Core;

internal static class Validation
{
    internal const int MaximumCredentialsPerRp = 1024;
    private static readonly UTF8Encoding StrictUtf8 = new(false, true);

    internal static int Utf8Length(string value)
    {
        try { return StrictUtf8.GetByteCount(value); }
        catch (EncoderFallbackException)
        {
            throw new PasskeyException(PasskeyError.InvalidRequest, "Text contains invalid Unicode.");
        }
    }

    internal static void RpId(string value)
    {
        if (string.IsNullOrEmpty(value) || value.Length > 253 || value != value.ToLowerInvariant() || System.Net.IPAddress.TryParse(value, out _)
            || value.Split('.').Any(label => label.Length is < 1 or > 63 || label[0] == '-' || label[^1] == '-'
                || label.Any(c => !char.IsAsciiLetterOrDigit(c) && c != '-')))
            throw new PasskeyException(PasskeyError.InvalidRequest, "RP ID must be a canonical ASCII DNS name.");
    }

    internal static void DisplayText(string value)
    {
        if (value is null || value.Length > 1024 || Utf8Length(value) > 1024)
            throw new PasskeyException(PasskeyError.InvalidRequest, "Display text exceeds the supported limit.");
    }

    internal static void Hash(ReadOnlySpan<byte> hash)
    {
        if (hash.Length != 32)
            throw new PasskeyException(PasskeyError.InvalidRequest, "Client data hash must contain 32 bytes.");
    }

    internal static void Verification(UserVerificationRequirement requirement)
    {
        if (!Enum.IsDefined(requirement))
            throw new PasskeyException(PasskeyError.InvalidRequest, "Invalid user verification requirement.");
    }

    internal static byte[] CredentialId(string value)
    {
        if (value is null || value.Length is < 1 or > 1364 || value.Any(c => !char.IsAsciiLetterOrDigit(c) && c is not '-' and not '_'))
            throw new PasskeyException(PasskeyError.InvalidRequest, "Invalid credential ID.");
        try
        {
            var decoded = Base64Url.DecodeFromChars(value);
            if (decoded.Length is < 1 or > 1023 || Base64Url.EncodeToString(decoded) != value)
                throw new FormatException();
            return decoded;
        }
        catch (FormatException)
        {
            throw new PasskeyException(PasskeyError.InvalidRequest, "Invalid credential ID.");
        }
    }

    internal static ReadOnlyCollection<string> CredentialIds(IEnumerable<string>? ids)
    {
        var values = ids?.Take(65).ToArray() ?? [];
        if (values.Length > 64)
            throw new PasskeyException(PasskeyError.InvalidRequest, "At most 64 credential descriptors are supported.");
        foreach (var id in values) CredentialId(id);
        return Array.AsReadOnly(values.Distinct(StringComparer.Ordinal).ToArray());
    }
}
