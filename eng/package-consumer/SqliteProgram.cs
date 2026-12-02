using System.Diagnostics;
using System.Reflection;
using System.Security.Cryptography;
using System.Text.Json;
using Fido2NetLib;
using Fido2NetLib.Objects;
using PasskeySharp.Core;
using PasskeySharp.Storage.Sqlite;
using PasskeySharp.WebAuthn;
using RpVerification = Fido2NetLib.Objects.UserVerificationRequirement;

using var nativeProbe = new Microsoft.Data.Sqlite.SqliteConnection("Data Source=:memory:");
nativeProbe.Open();
var nativeVersion = nativeProbe.ServerVersion;
PackageInspection.Check(System.Version.Parse(nativeVersion) >= new System.Version(3, 54, 1), "Native SQLite includes the Windows WAL reopen fix");
using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(90));
var token = timeout.Token;
if (args[0] is "register" or "authenticate" or "restore")
{
    var password = (await Console.In.ReadLineAsync(token) ?? throw new InvalidOperationException("Test password missing.")).ToCharArray();
    try
    {
        var vaultPath = Path.Combine(args[1], args[0] == "restore" ? "restored.db" : "vault.db");
        await using var vault = args[0] is "register" or "restore"
            ? await SqliteCredentialStore.CreateAsync(vaultPath, password, cancellationToken: token)
            : await SqliteCredentialStore.OpenAsync(vaultPath, cancellationToken: token);
        if (!vault.IsUnlocked) await vault.UnlockAsync(password, token);
        if (args[0] == "restore") await vault.ImportBackupAsync(Path.Combine(args[1], "backup.pskb"), password, password, token);
        // Simulated presence is test-only; password verification and crypto are real.
        var consent = new CallbackUserInteraction((request, _) => ValueTask.FromResult(new UserInteractionResult(request.OperationId, true, true, false)));
        var client = new PasskeyClient(vault, new FixedClientContextProvider("https://login.example.com"),
            new VaultUserInteraction(vault, consent, (_, _) => ValueTask.FromResult<char[]?>((char[])password.Clone())));
        var rp = new Fido2(new Fido2Configuration { RPID = "example.com", RPName = "Package test", Origins = new HashSet<string> { "https://login.example.com" } });
        var statePath = Path.Combine(args[1], "public-rp-state.json");
        PublicState state;
        if (args[0] == "register")
        {
            var options = rp.RequestNewCredential(new RequestNewCredentialParams
            {
                User = new Fido2User { Id = RandomNumberGenerator.GetBytes(32), Name = "package-test", DisplayName = "Disposable" },
                AttestationPreference = AttestationConveyancePreference.None,
                AuthenticatorSelection = new AuthenticatorSelection { ResidentKey = ResidentKeyRequirement.Required, UserVerification = RpVerification.Required }
            });
            var response = await client.RegisterAsync(options.ToJson(), token);
            var registered = await rp.MakeNewCredentialAsync(new MakeNewCredentialParams
            {
                OriginalOptions = options, AttestationResponse = JsonSerializer.Deserialize<AuthenticatorAttestationRawResponse>(response.ToJson())!,
                IsCredentialIdUniqueToUserCallback = (_, _) => Task.FromResult(true)
            }, token);
            state = new(registered.Id, registered.PublicKey, registered.User.Id);
            await File.WriteAllTextAsync(statePath, JsonSerializer.Serialize(state), token);
            await vault.ExportBackupAsync(Path.Combine(args[1], "backup.pskb"), password, password, token);
        }
        else
        {
            state = JsonSerializer.Deserialize<PublicState>(await File.ReadAllTextAsync(statePath, token))!;
            foreach (var discoverable in new[] { false, true })
            {
                var options = rp.GetAssertionOptions(new GetAssertionOptionsParams
                {
                    AllowedCredentials = discoverable ? [] : [new PublicKeyCredentialDescriptor(state.Id)], UserVerification = RpVerification.Required
                });
                var response = await client.AuthenticateAsync(options.ToJson(), token);
                var verified = await rp.MakeAssertionAsync(new MakeAssertionParams
                {
                    OriginalOptions = options, AssertionResponse = JsonSerializer.Deserialize<AuthenticatorAssertionRawResponse>(response.ToJson())!,
                    StoredPublicKey = state.PublicKey, StoredSignatureCounter = 0,
                    IsUserHandleOwnerOfCredentialIdCallback = (candidate, _) => Task.FromResult(candidate.UserHandle.SequenceEqual(state.UserHandle) && candidate.CredentialId.SequenceEqual(state.Id))
                }, token);
                PackageInspection.Check(verified.SignCount == 0, "Persistent fixed counter");
            }
        }
        Console.WriteLine(JsonSerializer.Serialize(new { operation = args[0], pid = Environment.ProcessId, credentialId = Convert.ToBase64String(state.Id), passed = true }));
    }
    finally { Array.Clear(password); }
    return;
}

var sourceFiles = PackageInspection.Verify(args[0], args[1], args[2], args[3], args[4], args[5], typeof(SqliteCredentialStore).Assembly);
var work = Path.Combine(args[4], "restart-" + Guid.NewGuid().ToString("N"));
Directory.CreateDirectory(work);
var secret = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)); // Disposable package-test secret, passed only on stdin.
async Task<JsonElement> Run(string operation)
{
    var start = new ProcessStartInfo("dotnet") { UseShellExecute = false, CreateNoWindow = true,
        RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true };
    start.ArgumentList.Add(Assembly.GetExecutingAssembly().Location);
    start.ArgumentList.Add(operation); start.ArgumentList.Add(work);
    using var process = Process.Start(start)!;
    var output = process.StandardOutput.ReadToEndAsync(token);
    var error = process.StandardError.ReadToEndAsync(token);
    try
    {
        await process.StandardInput.WriteLineAsync(secret.AsMemory(), token);
        process.StandardInput.Close();
        await process.WaitForExitAsync(token);
        PackageInspection.Check(process.ExitCode == 0, "Package child process: " + await error);
        return JsonSerializer.Deserialize<JsonElement>(await output);
    }
    finally { if (!process.HasExited) { process.Kill(entireProcessTree: true); await process.WaitForExitAsync(CancellationToken.None); } }
}
var registration = await Run("register");
var authentication = await Run("authenticate");
var restored = await Run("restore");
PackageInspection.Check(registration.GetProperty("pid").GetInt32() != authentication.GetProperty("pid").GetInt32(), "New process after registration exited");
PackageInspection.Check(registration.GetProperty("credentialId").GetString() == authentication.GetProperty("credentialId").GetString(), "Original credential restored, not re-registered");
PackageInspection.Check(registration.GetProperty("credentialId").GetString() == restored.GetProperty("credentialId").GetString(), "Encrypted backup restored the same key in a fresh process");
Console.WriteLine(JsonSerializer.Serialize(new { package = "PasskeySharp.Storage.Sqlite", version = args[5], sourceCommit = args[2],
    nativeSqliteVersion = nativeVersion,
    framework = System.Runtime.InteropServices.RuntimeInformation.FrameworkDescription, productSourcesEmbeddedAndMatchedToGit = sourceFiles,
    registration, authentication, restored, passed = true }, new JsonSerializerOptions { WriteIndented = true }));
internal sealed record PublicState(byte[] Id, byte[] PublicKey, byte[] UserHandle);
