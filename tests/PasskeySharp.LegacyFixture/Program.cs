using PasskeySharp.Core;
using PasskeySharp.Storage.Sqlite;
using PasskeySharp.WebAuthn;

// Uses the actually published preview.2 package, not current product code.
var password = (await Console.In.ReadLineAsync())!.ToCharArray();
try
{
    if (args[0] == "open")
    {
        try { await using var old = await SqliteCredentialStore.OpenAsync(args[1]); await old.UnlockAsync(password); Console.WriteLine("opened"); }
        catch (VaultException) { Console.WriteLine("rejected"); }
        return;
    }
    await using var vault = await SqliteCredentialStore.CreateAsync(args[1], password);
    var consent = new CallbackUserInteraction((r, _) => ValueTask.FromResult(new UserInteractionResult(r.OperationId, true, true, false)));
    var client = new PasskeyClient(vault, new FixedClientContextProvider("https://login.example.com"),
        new VaultUserInteraction(vault, consent, (_, _) => ValueTask.FromResult<char[]?>((char[])password.Clone())));
    Console.WriteLine((await client.RegisterAsync((await Console.In.ReadLineAsync())!)).ToJson());
}
finally { Array.Clear(password); }
