using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text.Json;
using Fido2NetLib;
using Fido2NetLib.Objects;
using PasskeySharp.Core;
using PasskeySharp.WebAuthn;
using RpVerification = Fido2NetLib.Objects.UserVerificationRequirement;

namespace PasskeySharp.IntegrationTests;

// All automatic approval/UV is confined to the test assembly.
internal sealed class SimulatedUser(bool verified = false) : IUserInteraction
{
    public int Calls { get; private set; }
    public UserInteractionRequest? LastRequest { get; private set; }
    public string? SelectedId { get; set; }
    public ValueTask<UserInteractionResult> AuthorizeAsync(UserInteractionRequest request, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        Calls++;
        LastRequest = request;
        return ValueTask.FromResult(new UserInteractionResult(request.OperationId, true, true, verified, SelectedId));
    }
}

internal sealed class RelyingPartyFixture
{
    public Fido2 Server { get; }
    public Fido2User User { get; } = new() { Id = RandomNumberGenerator.GetBytes(32), Name = "test-user", DisplayName = "Test User" };

    public RelyingPartyFixture(string rpId = "example.com", string origin = "https://login.example.com")
    {
        Server = new Fido2(new Fido2Configuration { RPID = rpId, RPName = "Test RP", Origins = new HashSet<string> { origin } });
    }

    public CredentialCreateOptions CreationOptions(RpVerification verification = RpVerification.Preferred,
        AttestationConveyancePreference attestation = AttestationConveyancePreference.None)
        => Server.RequestNewCredential(new RequestNewCredentialParams
        {
            User = User,
            AuthenticatorSelection = new AuthenticatorSelection { ResidentKey = ResidentKeyRequirement.Required, UserVerification = verification },
            AttestationPreference = attestation
        });

    public Task<RegisteredPublicKeyCredential> VerifyRegistration(CredentialCreateOptions options, string responseJson)
        => Server.MakeNewCredentialAsync(new MakeNewCredentialParams
        {
            AttestationResponse = JsonSerializer.Deserialize<AuthenticatorAttestationRawResponse>(responseJson)!,
            OriginalOptions = options,
            IsCredentialIdUniqueToUserCallback = (_, _) => Task.FromResult(true)
        }, TestContext.Current.CancellationToken);

    public AssertionOptions AssertionOptions(byte[]? credentialId = null, RpVerification verification = RpVerification.Preferred)
        => Server.GetAssertionOptions(new GetAssertionOptionsParams
        {
            AllowedCredentials = credentialId is null ? [] : [new PublicKeyCredentialDescriptor(credentialId)],
            UserVerification = verification
        });

    public Task<VerifyAssertionResult> VerifyAssertion(AssertionOptions options, string json, RegisteredPublicKeyCredential credential, byte[]? publicKey = null)
        => Server.MakeAssertionAsync(new MakeAssertionParams
        {
            AssertionResponse = JsonSerializer.Deserialize<AuthenticatorAssertionRawResponse>(json)!,
            OriginalOptions = options,
            StoredPublicKey = publicKey ?? credential.PublicKey,
            StoredSignatureCounter = credential.SignCount,
            IsUserHandleOwnerOfCredentialIdCallback = (args, _) => Task.FromResult(
                args.UserHandle.AsSpan().SequenceEqual(User.Id) && args.CredentialId.AsSpan().SequenceEqual(credential.Id))
        }, TestContext.Current.CancellationToken);

    public static string Id(byte[] value) => Base64Url.EncodeToString(value);
}
