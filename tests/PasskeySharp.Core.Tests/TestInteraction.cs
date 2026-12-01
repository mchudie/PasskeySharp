using PasskeySharp.Core;

namespace PasskeySharp.Core.Tests;

// Simulation only. Never compiled into the SDK assembly.
internal sealed class TestInteraction : IUserInteraction
{
    public bool Consent { get; set; } = true;
    public bool Presence { get; set; } = true;
    public bool Verified { get; set; }
    public string? SelectId { get; set; }
    public List<UserInteractionRequest> Requests { get; } = [];
    public ValueTask<UserInteractionResult> AuthorizeAsync(UserInteractionRequest request, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        Requests.Add(request);
        return ValueTask.FromResult(new UserInteractionResult(request.OperationId, Consent, Presence, Verified, SelectId));
    }
}

internal static class Requests
{
    public static readonly byte[] Hash = Enumerable.Range(0, 32).Select(i => (byte)i).ToArray();
    public static MakeCredentialRequest Create(string rp = "example.com", byte user = 1, IEnumerable<string>? exclude = null,
        UserVerificationRequirement uv = UserVerificationRequirement.Preferred, int[]? algorithms = null)
        => new(rp, "Example", new PasskeyUser([user], "user" + user, "User " + user), Hash, "https://" + rp, algorithms ?? [-7], exclude, uv);
    public static GetAssertionRequest Get(string rp = "example.com", IEnumerable<string>? allow = null,
        UserVerificationRequirement uv = UserVerificationRequirement.Preferred)
        => new(rp, Hash, "https://" + rp, allow, uv);
}
