using PasskeySharp.Core;
using PasskeySharp.SdkExample;
using PasskeySharp.WebAuthn;

if (args is ["--help"])
{
    Console.WriteLine("PasskeySharp SDK example: dotnet run --project samples/PasskeySharp.SdkExample -- https://your-rp.example");
    Console.WriteLine("Interactively enter register or authenticate, then a single line of standard options JSON. Enter quit to exit.");
    Console.WriteLine("The configured origin must come from your legitimate website session, not from untrusted options.");
    Console.WriteLine("Credentials live only until this process exits. This example does not perform UV or website HTTP.");
    return 0;
}
if (args.Length != 1 || Console.IsInputRedirected)
{
    Console.Error.WriteLine("Supply your trusted HTTPS origin and run in an interactive terminal; see --help.");
    return 2;
}

using var lifetime = new CancellationTokenSource();
Console.CancelKeyPress += (_, eventArgs) => { eventArgs.Cancel = true; lifetime.Cancel(); };
using var credentials = new InMemoryCredentialStore();
using var input = new CancellableConsoleReader();
var client = new PasskeyClient(credentials, new FixedClientContextProvider(args[0]), new ConsoleConsent(input, Console.Error));

try
{
    while (!lifetime.IsCancellationRequested)
    {
        Console.Error.WriteLine("register / authenticate / quit:");
        var command = await input.ReadLineAsync(lifetime.Token);
        if (command is null or "quit") break;
        if (command is not "register" and not "authenticate") continue;
        Console.Error.WriteLine("Paste one line of options JSON from your legitimate website session:");
        var optionsJson = await input.ReadLineAsync(lifetime.Token);
        if (optionsJson is null) break;
        try
        {
            var responseJson = command == "register"
                ? (await client.RegisterAsync(optionsJson, lifetime.Token)).ToJson()
                : (await client.AuthenticateAsync(optionsJson, lifetime.Token)).ToJson();
            Console.WriteLine(responseJson); // Caller submits this JSON through its own website session.
        }
        catch (PasskeyException error) { Console.Error.WriteLine($"{error.Error}: {error.Message}"); }
        catch (OperationCanceledException) when (!lifetime.IsCancellationRequested) { Console.Error.WriteLine("Operation timed out."); }
    }
}
catch (OperationCanceledException) when (lifetime.IsCancellationRequested) { }
return 0;
