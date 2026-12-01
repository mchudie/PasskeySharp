using System.Text.Json;
using PasskeySharp.Core;

namespace PasskeySharp.SdkExample;

// Optional HOST adapter, not an SDK dependency or default.
// The host must ensure these streams represent a real user's interaction.
// This example performs presence/consent only; it never claims user verification.
public sealed class ConsoleConsent(TextReader input, TextWriter output, bool verificationHandledSeparately = false) : IUserInteraction
{
    public async ValueTask<UserInteractionResult> AuthorizeAsync(UserInteractionRequest request, CancellationToken cancellationToken)
    {
        UserInteractionResult Denied() => new(request.OperationId, false, false, false);
        cancellationToken.ThrowIfCancellationRequested();
        if (request.RequireUserVerification && !verificationHandledSeparately)
        {
            await output.WriteLineAsync("This example has no identity verifier; required UV is refused.");
            return Denied();
        }

        // JSON escaping prevents untrusted display text from injecting terminal control sequences.
        await output.WriteLineAsync($"Operation: {request.Kind}; RP: {JsonSerializer.Serialize(request.RpId)}; Origin: {JsonSerializer.Serialize(request.ClientOrigin)}");
        if (request.User is not null)
            await output.WriteLineAsync($"Account: {JsonSerializer.Serialize(request.User.Name)}");
        string? selected = null;
        if (request.Candidates.Count > 0)
        {
            for (var i = 0; i < request.Candidates.Count; i++)
                await output.WriteLineAsync($"{i + 1}: {JsonSerializer.Serialize(request.Candidates[i].User.Name)}");
            if (request.Candidates.Count == 1) selected = request.Candidates[0].Id;
            else
            {
                await output.WriteLineAsync("Select an account number:");
                var choice = await input.ReadLineAsync(cancellationToken);
                if (!int.TryParse(choice, out var number) || number < 1 || number > request.Candidates.Count) return Denied();
                selected = request.Candidates[number - 1].Id;
            }
        }
        await output.WriteLineAsync("Type yes to authorize this operation:");
        var confirmation = await input.ReadLineAsync(cancellationToken);
        cancellationToken.ThrowIfCancellationRequested();
        return confirmation == "yes" ? new(request.OperationId, true, true, false, selected) : Denied();
    }
}
