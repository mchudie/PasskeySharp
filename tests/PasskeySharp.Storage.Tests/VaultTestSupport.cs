using System.Security.Cryptography;
using Fido2NetLib;
using Fido2NetLib.Objects;
using PasskeySharp.Core;
using PasskeySharp.Storage.Sqlite;
using PasskeySharp.WebAuthn;
using System.Text.Json;

namespace PasskeySharp.Storage.Tests;

internal sealed class VaultFixture : IAsyncDisposable
{
    internal static CancellationToken Token => TestContext.Current.CancellationToken;
    internal string DirectoryPath { get; }
    internal string Path { get; }
    internal char[] Password { get; } = ("test-only-" + Guid.NewGuid().ToString("N")).ToCharArray();
    internal SqliteCredentialStore Vault { get; private set; } = null!;
    private VaultFixture()
    {
        var root = new DirectoryInfo(AppContext.BaseDirectory);
        while (root is not null && !File.Exists(System.IO.Path.Combine(root.FullName, "PasskeySharp.slnx"))) root = root.Parent;
        DirectoryPath = System.IO.Path.Combine(root!.FullName, "artifacts", "phase-3-tests", Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(DirectoryPath);
        Path = System.IO.Path.Combine(DirectoryPath, "vault.db");
    }
    internal static async Task<VaultFixture> Create(SqliteVaultOptions? options = null)
    {
        var fixture = new VaultFixture();
        fixture.Vault = await SqliteCredentialStore.CreateAsync(fixture.Path, fixture.Password, options, Token);
        return fixture;
    }
    internal async Task Reopen()
    {
        await Vault.DisposeAsync();
        Vault = await SqliteCredentialStore.OpenAsync(Path, cancellationToken: Token);
    }
    internal PasskeyClient Client(string origin = "https://login.example.com", char[]? verificationPassword = null)
        => new(Vault, new FixedClientContextProvider(origin), new VaultUserInteraction(Vault, new TestConsent(),
            (_, _) => ValueTask.FromResult<char[]?>((char[])(verificationPassword ?? Password).Clone())));

    public async ValueTask DisposeAsync() { await Vault.DisposeAsync(); Array.Clear(Password); }
}

// Only presence/consent is simulated. VaultUserInteraction must derive and authenticate the actual password.
internal sealed class TestConsent : IUserInteraction
{
    internal string? Selected { get; set; }
    public ValueTask<UserInteractionResult> AuthorizeAsync(UserInteractionRequest request, CancellationToken token)
        => ValueTask.FromResult(new UserInteractionResult(request.OperationId, true, true, false, Selected));
}

internal sealed class RpFixture(string rpId = "example.com", string origin = "https://login.example.com")
{
    internal Fido2 Server { get; } = new(new Fido2Configuration { RPID = rpId, RPName = "Test", Origins = new HashSet<string> { origin } });
    internal Fido2User User { get; } = new() { Id = RandomNumberGenerator.GetBytes(32), Name = "private-account-marker", DisplayName = "private-display-marker" };
    internal CredentialCreateOptions Creation() => Server.RequestNewCredential(new RequestNewCredentialParams
    {
        User = User, AttestationPreference = AttestationConveyancePreference.None,
        AuthenticatorSelection = new AuthenticatorSelection { ResidentKey = ResidentKeyRequirement.Required, UserVerification = Fido2NetLib.Objects.UserVerificationRequirement.Required }
    });
    internal Task<RegisteredPublicKeyCredential> Register(CredentialCreateOptions options, string response) => Server.MakeNewCredentialAsync(new MakeNewCredentialParams
    {
        OriginalOptions = options, AttestationResponse = JsonSerializer.Deserialize<AuthenticatorAttestationRawResponse>(response)!,
        IsCredentialIdUniqueToUserCallback = (_, _) => Task.FromResult(true)
    }, VaultFixture.Token);
    internal AssertionOptions Request(byte[]? id = null) => Server.GetAssertionOptions(new GetAssertionOptionsParams
    {
        AllowedCredentials = id is null ? [] : [new PublicKeyCredentialDescriptor(id)],
        UserVerification = Fido2NetLib.Objects.UserVerificationRequirement.Required
    });
    internal Task<VerifyAssertionResult> Verify(AssertionOptions options, string response, RegisteredPublicKeyCredential record)
        => Server.MakeAssertionAsync(new MakeAssertionParams
        {
            OriginalOptions = options, AssertionResponse = JsonSerializer.Deserialize<AuthenticatorAssertionRawResponse>(response)!,
            StoredPublicKey = record.PublicKey, StoredSignatureCounter = record.SignCount,
            IsUserHandleOwnerOfCredentialIdCallback = (args, _) => Task.FromResult(args.UserHandle.AsSpan().SequenceEqual(User.Id) && args.CredentialId.AsSpan().SequenceEqual(record.Id))
        }, VaultFixture.Token);
}
