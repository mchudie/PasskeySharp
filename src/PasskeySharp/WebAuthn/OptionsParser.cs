using System.Buffers.Text;
using System.Text.Json;
using PasskeySharp.Core;

namespace PasskeySharp.WebAuthn;

internal sealed record RegistrationOptions(string? RpId, string RpName, PasskeyUser User, string Challenge,
    int[] Algorithms, string[] ExcludeIds, UserVerificationRequirement Verification, double? Timeout, bool CredProps);
internal sealed record AuthenticationOptions(string? RpId, string Challenge, string[] AllowIds,
    UserVerificationRequirement Verification, double? Timeout);

internal static class OptionsParser
{
    internal static RegistrationOptions Registration(string json)
    {
        using var document = Parse(json);
        var root = PublicKey(document.RootElement);
        ValidateStringArray(root, "hints");
        ValidateStringArray(root, "attestationFormats");
        var rp = RequiredObject(root, "rp");
        var user = RequiredObject(root, "user");
        var challenge = Binary(RequiredString(root, "challenge"), 1, 1024);
        var handle = Binary(RequiredString(user, "id"), 1, 64);
        var selection = OptionalObject(root, "authenticatorSelection");
        var attachment = OptionalString(selection, "authenticatorAttachment");
        if (attachment is not null && attachment != "platform")
            throw Unsupported("Only an in-process platform authenticator is supported.");
        _ = Requirement(OptionalString(selection, "residentKey"));
        _ = OptionalBool(selection, "requireResidentKey");
        var attestation = OptionalString(root, "attestation");
        // direct conveys this authenticator's own statement, which is none (WebAuthn section 8.7).
        // Whether none is acceptable remains a relying party policy decision.
        if (attestation is not (null or "none" or "direct"))
            throw Unsupported("Only none and direct attestation preferences are supported; the attestation format is always none.");
        var extensions = Extensions(root);
        return new RegistrationOptions(OptionalString(rp, "id"), RequiredString(rp, "name"),
            new PasskeyUser(handle, RequiredString(user, "name"), RequiredString(user, "displayName")),
            Base64Url.EncodeToString(challenge), Algorithms(root), Descriptors(root, "excludeCredentials"),
            Requirement(OptionalString(selection, "userVerification")), Timeout(root),
            OptionalBool(extensions, "credProps") == true);
    }

    internal static AuthenticationOptions Authentication(string json)
    {
        using var document = Parse(json);
        var root = PublicKey(document.RootElement);
        ValidateStringArray(root, "hints");
        _ = Extensions(root);
        return new AuthenticationOptions(OptionalString(root, "rpId"),
            Base64Url.EncodeToString(Binary(RequiredString(root, "challenge"), 1, 1024)),
            Descriptors(root, "allowCredentials"), Requirement(OptionalString(root, "userVerification")), Timeout(root));
    }

    private static JsonDocument Parse(string json)
    {
        if (json is null || json.Length > 65_536 || Validation.Utf8Length(json) > 65_536)
            throw Invalid("Options exceed 64 KiB.");
        try
        {
            var document = JsonDocument.Parse(json, new JsonDocumentOptions { MaxDepth = 16 });
            try
            {
                if (document.RootElement.ValueKind != JsonValueKind.Object) throw Invalid("Expected an options object.");
                ValidateUniqueNames(document.RootElement);
                return document;
            }
            catch { document.Dispose(); throw; }
        }
        catch (JsonException) { throw Invalid("Malformed options JSON."); }
        catch (InvalidOperationException) { throw Invalid("Invalid Unicode in options JSON."); }
    }

    private static void ValidateUniqueNames(JsonElement element)
    {
        if (element.ValueKind == JsonValueKind.Object)
        {
            var names = new HashSet<string>(StringComparer.Ordinal);
            foreach (var property in element.EnumerateObject())
            {
                if (!names.Add(property.Name)) throw Invalid("Duplicate JSON property.");
                ValidateUniqueNames(property.Value);
            }
        }
        else if (element.ValueKind == JsonValueKind.Array)
            foreach (var item in element.EnumerateArray()) ValidateUniqueNames(item);
        else if (element.ValueKind == JsonValueKind.String)
            _ = element.GetString(); // Validate escaped UTF-16, including values in ignored extensions.
    }

    private static JsonElement PublicKey(JsonElement root)
    {
        var mediation = OptionalString(root, "mediation");
        if (mediation is not null && mediation is not "optional" and not "required")
            throw Unsupported("Conditional and silent mediation are not supported.");
        return root.TryGetProperty("publicKey", out var value)
            ? value.ValueKind == JsonValueKind.Object ? value : throw Invalid("publicKey must be an object.") : root;
    }

    private static int[] Algorithms(JsonElement root)
    {
        if (!Present(root, "pubKeyCredParams", out var list)) return [-7, -257];
        if (list.ValueKind != JsonValueKind.Array || list.GetArrayLength() > 64) throw Invalid("Invalid algorithm list.");
        if (list.GetArrayLength() == 0) return [-7, -257]; // WebAuthn L3 client defaults.
        var values = new List<int>();
        foreach (var item in list.EnumerateArray())
        {
            if (item.ValueKind != JsonValueKind.Object) throw Invalid("Invalid algorithm descriptor.");
            var type = RequiredString(item, "type");
            if (!item.TryGetProperty("alg", out var alg) || alg.ValueKind != JsonValueKind.Number || !alg.TryGetInt32(out var number)) throw Invalid("Invalid algorithm.");
            if (type == "public-key") values.Add(number);
        }
        if (values.Count == 0) throw new PasskeyException(PasskeyError.UnsupportedAlgorithm, "No public-key algorithm offered.");
        return values.ToArray();
    }

    private static string[] Descriptors(JsonElement root, string name)
    {
        if (!Present(root, name, out var list)) return [];
        if (list.ValueKind != JsonValueKind.Array || list.GetArrayLength() > 64) throw Invalid("Invalid credential list.");
        var values = new List<string>();
        foreach (var item in list.EnumerateArray())
        {
            if (item.ValueKind != JsonValueKind.Object || RequiredString(item, "type") != "public-key")
                throw Invalid("Invalid credential descriptor.");
            var id = Binary(RequiredString(item, "id"), 1, 1023);
            ValidateStringArray(item, "transports");
            values.Add(Base64Url.EncodeToString(id));
        }
        return values.Distinct(StringComparer.Ordinal).ToArray();
    }

    private static JsonElement Extensions(JsonElement root)
    {
        var extensions = OptionalObject(root, "extensions");
        if (extensions.ValueKind == JsonValueKind.Undefined) return extensions;
        _ = OptionalBool(extensions, "credProps");
        var protection = OptionalString(extensions, "credentialProtectionPolicy");
        if (protection is not (null or "userVerificationOptional" or "userVerificationOptionalWithCredentialIDList" or "userVerificationRequired"))
            throw Invalid("Invalid credential protection policy.");
        if (OptionalBool(extensions, "enforceCredentialProtectionPolicy") == true)
            throw Unsupported("Enforced credential protection is not implemented.");
        if (Present(extensions, "appid", out _) || Present(extensions, "appidExclude", out _))
            throw Unsupported("Legacy AppID extensions are not supported.");
        var largeBlob = OptionalObject(extensions, "largeBlob");
        var support = OptionalString(largeBlob, "support");
        if (support is not (null or "preferred" or "required")) throw Invalid("Invalid largeBlob support requirement.");
        if (support == "required")
            throw Unsupported("Required largeBlob storage is not supported.");
        // Unknown/optional extensions are ignored, and no result is fabricated.
        return extensions;
    }

    private static UserVerificationRequirement Requirement(string? value) => value switch
    {
        null or "preferred" => UserVerificationRequirement.Preferred,
        "required" => UserVerificationRequirement.Required,
        "discouraged" => UserVerificationRequirement.Discouraged,
        _ => throw Invalid("Invalid requirement.")
    };

    private static double? Timeout(JsonElement root)
    {
        if (!Present(root, "timeout", out var value)) return null;
        if (value.ValueKind != JsonValueKind.Number || !value.TryGetDouble(out var number)
            || !double.IsFinite(number) || number < 0) throw Invalid("Invalid timeout.");
        return number;
    }

    private static byte[] Binary(string value, int min, int max)
    {
        if (value.Length > (max + 2) / 3 * 4 || value.Any(c => !char.IsAsciiLetterOrDigit(c) && c is not '-' and not '_'))
            throw Invalid("Invalid base64url.");
        try
        {
            var bytes = Base64Url.DecodeFromChars(value);
            if (bytes.Length < min || bytes.Length > max || Base64Url.EncodeToString(bytes) != value)
                throw new FormatException();
            return bytes;
        }
        catch (FormatException) { throw Invalid("Invalid base64url or binary field length."); }
    }

    private static bool Present(JsonElement parent, string name, out JsonElement value)
    {
        value = default;
        if (parent.ValueKind != JsonValueKind.Object || !parent.TryGetProperty(name, out value)) return false;
        // A malformed explicit value must not turn an allow list or verification requirement into a default.
        if (value.ValueKind == JsonValueKind.Null) throw Invalid("Null is not valid for: " + name);
        return true;
    }

    private static void ValidateStringArray(JsonElement parent, string name)
    {
        if (!Present(parent, name, out var value)) return;
        if (value.ValueKind != JsonValueKind.Array || value.GetArrayLength() > 64)
            throw Invalid("Expected a bounded string array: " + name);
        foreach (var item in value.EnumerateArray())
            if (item.ValueKind != JsonValueKind.String || Validation.Utf8Length(item.GetString()!) > 1024)
                throw Invalid("Invalid string array entry: " + name);
    }

    private static string RequiredString(JsonElement parent, string name)
        => OptionalString(parent, name) ?? throw Invalid("Missing required string: " + name);

    private static string? OptionalString(JsonElement parent, string name)
    {
        if (!Present(parent, name, out var value)) return null;
        if (value.ValueKind != JsonValueKind.String) throw Invalid("Expected string: " + name);
        var text = value.GetString()!;
        if (Validation.Utf8Length(text) > 4096) throw Invalid("String is too long.");
        return text;
    }

    private static bool? OptionalBool(JsonElement parent, string name)
    {
        if (!Present(parent, name, out var value)) return null;
        return value.ValueKind switch
        {
            JsonValueKind.True => true,
            JsonValueKind.False => false,
            _ => throw Invalid("Expected boolean: " + name)
        };
    }

    private static JsonElement RequiredObject(JsonElement parent, string name)
    {
        var value = OptionalObject(parent, name);
        return value.ValueKind == JsonValueKind.Object ? value : throw Invalid("Missing object: " + name);
    }

    private static JsonElement OptionalObject(JsonElement parent, string name)
    {
        if (!Present(parent, name, out var value)) return default;
        return value.ValueKind == JsonValueKind.Object ? value : throw Invalid("Expected object: " + name);
    }

    private static PasskeyException Invalid(string message) => new(PasskeyError.InvalidRequest, message);
    private static PasskeyException Unsupported(string message) => new(PasskeyError.UnsupportedFeature, message);
}
