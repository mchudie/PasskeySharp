using System.Buffers.Text;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using Fido2NetLib;
using Fido2NetLib.Objects;
using PasskeySharp.Core;
using PasskeySharp.WebAuthn;
using PasskeySharp.PortabilityExample;
using RpVerification = Fido2NetLib.Objects.UserVerificationRequirement;

if (args.Length > 0 && args[0] == "portable-auth") { await PortablePackageChecks.ChildAsync(args); return 0; }
if (args.Length != 6)
{
    Console.Error.WriteLine("Arguments: nupkg snupkg sourceCommit repositoryRoot consumerRoot version");
    return 2;
}

try
{
    var sourceFiles = PackageInspection.Verify(args[0], args[1], args[2], args[3], args[4], args[5]);
    using var cancellation = new CancellationTokenSource(TimeSpan.FromSeconds(90));
    var token = cancellation.Token;
    var portability = new List<object>();
    foreach (var algorithm in new[] { -7, -257, -8 })
    {
    var rp = new Fido2(new Fido2Configuration
    {
        RPID = "example.com",
        RPName = "Independent package consumer",
        Origins = new HashSet<string> { "https://login.example.com" }
    });
    var user = new Fido2User { Id = RandomNumberGenerator.GetBytes(32), Name = "test-only", DisplayName = "Disposable test account" };
    var options = rp.RequestNewCredential(new RequestNewCredentialParams
    {
        User = user,
        AttestationPreference = AttestationConveyancePreference.None,
        AuthenticatorSelection = new AuthenticatorSelection { ResidentKey = ResidentKeyRequirement.Required, UserVerification = RpVerification.Required }
    });
    var offered = JsonNode.Parse(options.ToJson())!;
    offered["pubKeyCredParams"] = new JsonArray(new JsonObject { ["type"] = "public-key", ["alg"] = algorithm });
    options = JsonSerializer.Deserialize<CredentialCreateOptions>(offered.ToJsonString())!;
    var rowPath = Path.Combine(args[4], $"account-{algorithm}.json");
    string? accountField = null;
    var saves = 0;
    var store = new AccountFieldCredentialStore("example.com", null, async (expected, next, ct) =>
    {
        if (accountField != expected) return false;
        await File.WriteAllTextAsync(rowPath, JsonSerializer.Serialize(new { PasskeyData = next }), ct);
        accountField = next; saves++; return true;
    });
    var context = new FixedClientContextProvider("https://login.example.com");
    var deniedClient = new PasskeyClient(store, context);
    try
    {
        await deniedClient.RegisterAsync(options.ToJson(), token);
        throw new InvalidOperationException("Missing user interaction was accepted.");
    }
    catch (PasskeyException error) when (error.Error == PasskeyError.NotAllowed) { }

    // Explicit simulation for this disposable package test only. Never a product authorization provider.
    var simulation = new CallbackUserInteraction((request, ct) =>
    {
        ct.ThrowIfCancellationRequested();
        return ValueTask.FromResult(new UserInteractionResult(request.OperationId, Consent: true, UserPresent: true,
            UserVerified: true, SelectedCredentialId: request.Candidates.SingleOrDefault()?.Id));
    });
    var client = new PasskeyClient(store, context, simulation);
    var response = await client.RegisterAsync(options.ToJson(), token);
    PackageInspection.Check(response.Response.PublicKeyAlgorithm == algorithm, "Negotiated Level 3 registration result");
    if (algorithm == -7)
    {
        using var publicKey = ECDsa.Create();
        var spki = Base64Url.DecodeFromChars(response.Response.PublicKey);
        publicKey.ImportSubjectPublicKeyInfo(spki, out var read);
        PackageInspection.Check(read == spki.Length, "SPKI public key");
    }
    var registered = await rp.MakeNewCredentialAsync(new MakeNewCredentialParams
    {
        AttestationResponse = JsonSerializer.Deserialize<AuthenticatorAttestationRawResponse>(response.ToJson())!,
        OriginalOptions = options,
        IsCredentialIdUniqueToUserCallback = (_, _) => Task.FromResult(true)
    }, token);
    PackageInspection.Check(registered.AttestationFormat == "none" && registered.SignCount == 0, "Independent RP accepted registration");

    // Recreate the SDK instance, keeping only the caller-owned store.
    var secondClient = new PasskeyClient(store, context, simulation);
    foreach (var discoverable in new[] { false, true })
    {
        var request = rp.GetAssertionOptions(new GetAssertionOptionsParams
        {
            AllowedCredentials = discoverable ? [] : [new PublicKeyCredentialDescriptor(registered.Id)],
            UserVerification = RpVerification.Required
        });
        var assertion = await secondClient.AuthenticateAsync(request.ToJson(), token);
        async Task Verify(string json)
        {
            var verified = await rp.MakeAssertionAsync(new MakeAssertionParams
            {
                AssertionResponse = JsonSerializer.Deserialize<AuthenticatorAssertionRawResponse>(json)!,
                OriginalOptions = request,
                StoredPublicKey = registered.PublicKey,
                StoredSignatureCounter = registered.SignCount,
                IsUserHandleOwnerOfCredentialIdCallback = (args, _) => Task.FromResult(
                    args.UserHandle.AsSpan().SequenceEqual(user.Id) && args.CredentialId.AsSpan().SequenceEqual(registered.Id))
            }, token);
            PackageInspection.Check(verified.CredentialId.SequenceEqual(registered.Id), "Independent RP accepted assertion");
        }
        await Verify(assertion.ToJson());
        var changed = JsonNode.Parse(assertion.ToJson())!;
        var signature = Base64Url.DecodeFromChars(assertion.Response.Signature);
        signature[^1] ^= 1;
        changed["response"]!["signature"] = Base64Url.EncodeToString(signature);
        try
        {
            await Verify(changed.ToJsonString());
            throw new InvalidOperationException("Tampered assertion was accepted.");
        }
        catch (Fido2VerificationException) { }
    }
    PackageInspection.Check(saves == 1, "Only registration saved the account field");
    using var source = (await store.ReadAsync("example.com", response.Id, token))!;
    portability.Add(await PortablePackageChecks.RunAsync(source, rp, registered, user, args[4], rowPath, token));
    }

    Console.WriteLine(JsonSerializer.Serialize(new
    {
        package = "PasskeySharp",
        version = args[5],
        sourceCommit = args[2],
        framework = RuntimeInformation.FrameworkDescription,
        os = RuntimeInformation.OSDescription,
        architecture = RuntimeInformation.ProcessArchitecture.ToString(),
        sdkAssembly = typeof(PasskeyClient).Assembly.GetName().Name,
        informationalVersion = typeof(PasskeyClient).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()!.InformationalVersion,
        productSourcesEmbeddedAndMatchedToGit = sourceFiles,
        algorithms = new[] { -7, -257, -8 },
        portability,
        sourceLinkRemoteFetch = "Not verified: embedded source and commit mapping are validated offline; remote retrieval is not exercised.",
        checks = new[] { "real PackageReference and isolated cache", "single implementation assembly", "licenses/readme/XML docs",
            "matching portable PDB and symbols", "SourceLink commit mapping and embedded source hashes",
            "deny by default", "independent registration validation", "allow-list and discoverable authentication", "tamper rejection" },
        passed = true
    }, new JsonSerializerOptions { WriteIndented = true }));
    return 0;
}
catch (Exception error)
{
    Console.Error.WriteLine(error);
    return 1;
}
