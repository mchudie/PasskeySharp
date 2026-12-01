using System.Text.Json;
using System.Text.Json.Nodes;
using PasskeySharp.Core;
using PasskeySharp.Storage.Sqlite;
using PasskeySharp.TestSupport;
using PasskeySharp.WebAuthn;

// Disposable test credentials only. This harness is not a product executable or an unattended authorization option.
using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(45));
var token = timeout.Token;
var passwordText = await Console.In.ReadLineAsync(token) ?? throw new InvalidOperationException("Test password missing on stdin.");
var password = passwordText.ToCharArray();
passwordText = "";
try
{
    await using var vault = await SqliteCredentialStore.OpenAsync(args[1], cancellationToken: token);
    await vault.UnlockAsync(password, token);
    var presence = new CallbackUserInteraction((request, ct) =>
    {
        ct.ThrowIfCancellationRequested();
        var selected = request.Candidates.SingleOrDefault()?.Id;
        return ValueTask.FromResult(new UserInteractionResult(request.OperationId, true, true, false, selected));
    });
    var user = new VaultUserInteraction(vault, presence, (_, _) => ValueTask.FromResult<char[]?>((char[])password.Clone()));
    if (args[0] == "crash-write" || args[0] == "write")
    {
        if (args[0] == "crash-write")
        {
            var target = Enum.Parse<VaultWritePhase>(args[2]);
            vault.WriteObserver = phase =>
            {
                if (phase != target) return;
                Console.WriteLine("CHECKPOINT " + phase);
                Console.Out.Flush();
                Thread.Sleep(Timeout.Infinite); // Parent test kills this process at a bounded checkpoint.
            };
        }
        var account = args[0] == "write" ? args[2] : "AQ";
        var json = new JsonObject
        {
            ["rp"] = new JsonObject { ["id"] = "example.com", ["name"] = "Crash test" },
            ["user"] = new JsonObject { ["id"] = account, ["name"] = "test-user", ["displayName"] = "Test" },
            ["challenge"] = System.Buffers.Text.Base64Url.EncodeToString(new byte[32]),
            ["pubKeyCredParams"] = new JsonArray(new JsonObject { ["type"] = "public-key", ["alg"] = -7 }),
            ["authenticatorSelection"] = new JsonObject { ["userVerification"] = "required", ["residentKey"] = "required" }
        };
        var result = await new PasskeyClient(vault, new FixedClientContextProvider("https://example.com"), user).RegisterAsync(json.ToJsonString(), token);
        Console.WriteLine(JsonSerializer.Serialize(new { credentialId = result.Id, pid = Environment.ProcessId }));
        return 0;
    }
    var origin = args[2];
    using var http = new DemoHttp(origin, args[3]);
    var kind = args[0] == "register" ? "registration" : "authentication";
    var options = await http.Begin(kind, args[4], token);
    var client = new PasskeyClient(vault, new FixedClientContextProvider(origin), user);
    var response = kind == "registration"
        ? (await client.RegisterAsync(options.ToJsonString(), token)).ToJson()
        : (await client.AuthenticateAsync(options.ToJsonString(), token)).ToJson();
    var accepted = await http.Complete(kind, options, response, token);
    using var me = await http.Http.GetAsync("/api/me", token);
    me.EnsureSuccessStatusCode();
    using var responseObject = JsonDocument.Parse(response);
    var authenticatorData = System.Buffers.Text.Base64Url.DecodeFromChars(
        responseObject.RootElement.GetProperty("response").GetProperty("authenticatorData").GetString()!);
    var counter = System.Buffers.Binary.BinaryPrimitives.ReadUInt32BigEndian(authenticatorData.AsSpan(33, 4));
    if (counter != 0 || (authenticatorData[32] & 0x1D) != 0x0D)
        throw new InvalidOperationException("Unexpected persistent credential counter or UP/UV/BE/BS profile.");
    Console.WriteLine(JsonSerializer.Serialize(new { credentialId = responseObject.RootElement.GetProperty("id").GetString(),
        account = accepted.GetProperty("account").GetString(), success = true, counter, flags = authenticatorData[32], pid = Environment.ProcessId }));
    return 0;
}
finally { Array.Clear(password); }
