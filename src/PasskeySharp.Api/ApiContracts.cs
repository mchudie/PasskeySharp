using System.Text.Json;
using System.Text.Json.Serialization;
using PasskeySharp.Core;

namespace PasskeySharp.Api;

internal sealed record CeremonyBody(JsonElement Options);
internal sealed record EmptyBody;
internal sealed record OperationReceipt(string OperationId, DateTimeOffset ExpiresAt);
internal sealed record OperationStatus(string OperationId, string Kind, string State, DateTimeOffset ExpiresAt,
    string? Error, bool MayHaveCommitted);
internal sealed record CredentialSummary(string Id, string Name, string DisplayName, int Algorithm, bool Discoverable, bool BackupEligible, bool BackupState);
internal sealed record LocalPrompt(string OperationId, string Application, string Kind, string RpId, string Origin,
    string RequestDigest, bool NeedPassword, bool NeedBackupPassword = false, bool ConfirmBackupPassword = false,
    UserInteractionRequest? Ceremony = null, string? CredentialId = null);

internal sealed class LocalApproval(bool approved, char[]? password = null, char[]? backupPassword = null, string? selectedCredentialId = null) : IDisposable
{
    internal bool Approved { get; } = approved;
    internal char[]? Password { get; set; } = password;
    internal char[]? BackupPassword { get; } = backupPassword;
    internal string? SelectedCredentialId { get; } = selectedCredentialId;
    public void Dispose() { if (Password is not null) Array.Clear(Password); if (BackupPassword is not null) Array.Clear(BackupPassword); }
}

// Trusted local host callback, supplied by the terminal in the executable. There is no HTTP approval endpoint or configuration switch.
internal delegate ValueTask<LocalApproval> LocalApprovalCallback(LocalPrompt prompt, CancellationToken token);

internal sealed class ApiFault(int status, string code) : Exception(code)
{
    internal int Status { get; } = status;
    internal string Code { get; } = code;
}

internal static class ApiJson
{
    internal static readonly JsonSerializerOptions Options = new(JsonSerializerDefaults.Web)
    {
        PropertyNameCaseInsensitive = false,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        RespectRequiredConstructorParameters = true,
        MaxDepth = 20
    };

    internal static T Parse<T>(ReadOnlyMemory<byte> bytes)
    {
        using var document = JsonDocument.Parse(bytes, new JsonDocumentOptions { MaxDepth = 20 });
        CheckDuplicates(document.RootElement);
        return document.RootElement.Deserialize<T>(Options) ?? throw new JsonException();
    }

    private static void CheckDuplicates(JsonElement value)
    {
        if (value.ValueKind == JsonValueKind.Object)
        {
            var names = new HashSet<string>(StringComparer.Ordinal);
            foreach (var property in value.EnumerateObject())
            {
                if (!names.Add(property.Name)) throw new JsonException();
                CheckDuplicates(property.Value);
            }
        }
        else if (value.ValueKind == JsonValueKind.Array)
            foreach (var child in value.EnumerateArray()) CheckDuplicates(child);
    }
}

internal static class ApiScopes
{
    internal static readonly string[] All = ["register", "authenticate", "credentials.read", "credentials.delete",
        "backup.export", "backup.import", "vault.lock", "vault.unlock", "pairings.revoke"];
}
