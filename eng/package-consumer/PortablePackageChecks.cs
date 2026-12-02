using System.Buffers.Text;
using System.Diagnostics;
using System.Reflection;
using System.Security.Cryptography;
using System.Text.Json;
using Fido2NetLib;
using Fido2NetLib.Objects;
using PasskeySharp.Core;
using PasskeySharp.PortabilityExample;
using PasskeySharp.WebAuthn;

// Disposable package-consumer fixtures only. No real website or automatic product authorization.
internal static class PortablePackageChecks
{
    internal static async Task<object> RunAsync(CredentialSource source, Fido2 rp, RegisteredPublicKeyCredential registered,
        Fido2User user, string directory, string rowPath, CancellationToken token)
    {
        var plain = PasskeyData.SerializeUnencrypted(source);
        using (var row = JsonDocument.Parse(await File.ReadAllTextAsync(rowPath, token)))
            PackageInspection.Check(row.RootElement.GetProperty("PasskeyData").GetString() == plain, "Account field committed before registration returned");
        var bytes = PasskeyData.SerializeUnencryptedBytes(source);
        try
        {
            using var binary = PasskeyData.DeserializeUnencryptedBytes(bytes);
            PackageInspection.Check(PasskeyData.SerializeUnencrypted(binary) == plain, "Binary core API uses the same payload");
        }
        finally { CryptographicOperations.ZeroMemory(bytes); }
        var key = RandomNumberGenerator.GetBytes(32); const string password = "Synthetic-package-password!";
        var containers = new[] { plain, PasskeyData.SerializeWithPassword(source, password, cancellationToken: token), PasskeyData.SerializeWithKey(source, key) };
        Reject(() => PasskeyData.DeserializeWithPassword(containers[1], "incorrect", token), PasskeyDataError.AuthenticationFailed);
        Reject(() => PasskeyData.DeserializeWithKey(containers[2], new byte[32]), PasskeyDataError.AuthenticationFailed);
        Reject(() => PasskeyData.DeserializeUnencrypted(containers[1]), PasskeyDataError.WrongProtection);
        var changed = Base64Url.DecodeFromChars(containers[2].AsSpan(5)); changed[^1] ^= 1;
        Reject(() => PasskeyData.DeserializeWithKey("pskk:" + Base64Url.EncodeToString(changed), key), PasskeyDataError.AuthenticationFailed);
        File.Delete(rowPath);
        var processes = new List<int>();
        try
        {
            for (var i = 0; i < containers.Length; i++)
            {
                var mode = (PasskeyDataProtection)i;
                PackageInspection.Check(PasskeyData.GetProtection(containers[i]) == mode, "Distinct representation marker");
                var path = Path.Combine(directory, $"export-{source.Info.Algorithm}-{mode}.txt");
                await File.WriteAllTextAsync(path, containers[i], token);
                var options = rp.GetAssertionOptions(new GetAssertionOptionsParams
                {
                    AllowedCredentials = [new PublicKeyCredentialDescriptor(registered.Id)],
                    UserVerification = Fido2NetLib.Objects.UserVerificationRequirement.Required
                });
                var start = new ProcessStartInfo("dotnet") { UseShellExecute = false, CreateNoWindow = true,
                    RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true };
                start.ArgumentList.Add(Assembly.GetExecutingAssembly().Location);
                start.ArgumentList.Add("portable-auth"); start.ArgumentList.Add(path); start.ArgumentList.Add(mode.ToString());
                using var child = Process.Start(start)!;
                var output = child.StandardOutput.ReadToEndAsync(token); var error = child.StandardError.ReadToEndAsync(token);
                try
                {
                    await child.StandardInput.WriteLineAsync((i == 1 ? password : "").AsMemory(), token);
                    await child.StandardInput.WriteLineAsync((i == 2 ? Base64Url.EncodeToString(key) : "").AsMemory(), token);
                    await child.StandardInput.WriteLineAsync(options.ToJson().AsMemory(), token); child.StandardInput.Close();
                    await child.WaitForExitAsync(token);
                    PackageInspection.Check(child.ExitCode == 0, "Portable package child: " + await error);
                    using var result = JsonDocument.Parse(await output);
                    processes.Add(result.RootElement.GetProperty("pid").GetInt32());
                    var response = result.RootElement.GetProperty("response").GetRawText();
                    var verified = await rp.MakeAssertionAsync(new MakeAssertionParams
                    {
                        OriginalOptions = options, AssertionResponse = JsonSerializer.Deserialize<AuthenticatorAssertionRawResponse>(response)!,
                        StoredPublicKey = registered.PublicKey, StoredSignatureCounter = 0,
                        IsUserHandleOwnerOfCredentialIdCallback = (candidate, _) => Task.FromResult(
                            candidate.UserHandle.SequenceEqual(user.Id) && candidate.CredentialId.SequenceEqual(registered.Id))
                    }, token);
                    PackageInspection.Check(verified.SignCount == 0 && verified.CredentialId.SequenceEqual(registered.Id), "Original registration accepted a new-process challenge");
                    PackageInspection.Check(await File.ReadAllTextAsync(path, token) == containers[i], "Authentication did not rewrite exported data");
                }
                finally
                {
                    if (!child.HasExited) { child.Kill(entireProcessTree: true); await child.WaitForExitAsync(CancellationToken.None); }
                }
            }
        }
        finally { CryptographicOperations.ZeroMemory(key); }
        return new { algorithm = source.Info.Algorithm, forms = containers.Length, originalAccountRowRemoved = !File.Exists(rowPath),
            newProcessIds = processes, independentRpAccepted = true, noAuthenticationWrite = true, wrongUnlockAndTamperRejected = true };
    }

    internal static async Task ChildAsync(string[] args)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30)); var token = timeout.Token;
        var password = (await Console.In.ReadLineAsync(token) ?? "").ToCharArray();
        var keyText = await Console.In.ReadLineAsync(token) ?? "";
        var key = keyText.Length == 0 ? [] : Base64Url.DecodeFromChars(keyText);
        var options = await Console.In.ReadLineAsync(token) ?? throw new InvalidDataException("Missing options.");
        var data = await File.ReadAllTextAsync(args[1], token); var mode = Enum.Parse<PasskeyDataProtection>(args[2]);
        try
        {
            using var source = mode switch
            {
                PasskeyDataProtection.Unencrypted => PasskeyData.DeserializeUnencrypted(data),
                PasskeyDataProtection.Password => PasskeyData.DeserializeWithPassword(data, password, token),
                _ => PasskeyData.DeserializeWithKey(data, key)
            };
            var store = new AccountFieldCredentialStore("example.com", PasskeyData.SerializeUnencrypted(source)); // No write callback.
            var testOnly = new CallbackUserInteraction((request, _) => ValueTask.FromResult(new UserInteractionResult(request.OperationId, true, true, true)));
            var client = new PasskeyClient(store, new FixedClientContextProvider("https://login.example.com"), testOnly);
            var response = await client.AuthenticateAsync(options, token);
            Console.WriteLine(JsonSerializer.Serialize(new { pid = Environment.ProcessId, response = JsonSerializer.Deserialize<JsonElement>(response.ToJson()) }));
        }
        finally { Array.Clear(password); CryptographicOperations.ZeroMemory(key); }
    }
    private static void Reject(Func<CredentialSource> read, PasskeyDataError expected)
    {
        try { using var unexpected = read(); }
        catch (PasskeyDataException error) when (error.Error == expected) { return; }
        throw new InvalidOperationException("Portable package accepted an invalid input.");
    }
}
