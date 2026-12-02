using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading.Channels;
using PasskeySharp.Core;
using PasskeySharp.Storage.Sqlite;
using PasskeySharp.WebAuthn;

namespace PasskeySharp.Api;

internal sealed record OperationResult(string? Json = null, string? BackupPath = null, string? Warning = null);

internal sealed class OperationQueue(ApiRuntime runtime, ILogger<OperationQueue> logger) : BackgroundService
{
    private sealed class Operation : IDisposable
    {
        internal readonly string Id = Guid.NewGuid().ToString("N");
        internal required PairedApplication Owner;
        internal required string Kind;
        internal required string Input;
        internal string? Upload;
        internal CredentialStoreSession? Session;
        internal readonly DateTimeOffset ExpiresAt = DateTimeOffset.UtcNow.AddMinutes(2);
        internal readonly CancellationTokenSource Deadline = new(TimeSpan.FromMinutes(2));
        internal readonly CancellationTokenSource Cancelled = new();
        internal string State = "queued";
        internal string? Error;
        internal bool Started;
        internal bool Processed;
        internal OperationResult? Result;
        internal bool MayHaveCommitted => Started && Kind is "register" or "credentials.delete" or "backup.export" or "backup.import" or "vault.unlock";
        internal void Check(bool checkSession = true)
        {
            Cancelled.Token.ThrowIfCancellationRequested(); Deadline.Token.ThrowIfCancellationRequested(); Owner.Revoked.ThrowIfCancellationRequested();
            if (checkSession) Session?.InvalidationToken.ThrowIfCancellationRequested();
        }
        public void Dispose() { Deadline.Dispose(); Cancelled.Dispose(); }
    }

    private readonly object _gate = new();
    private readonly Dictionary<string, Operation> _operations = new(StringComparer.Ordinal);
    private readonly Channel<Operation> _queue = Channel.CreateBounded<Operation>(new BoundedChannelOptions(8) { SingleReader = true, FullMode = BoundedChannelFullMode.Wait });
    private int _locksInProgress;

    internal OperationReceipt Start(PairedApplication owner, string kind, string input = "", string? upload = null)
    {
        owner.Require(kind);
        lock (_gate)
        {
            if (_locksInProgress != 0) throw new ApiFault(409, "vault_locked");
            if (_operations.Count >= 32 || _operations.Values.Count(o => o.Owner == owner && o.State is "queued" or "awaitingAuthorization" or "executing") >= 4)
                throw new ApiFault(429, "operation_capacity");
            var session = kind == "vault.unlock" ? null : runtime.Vault.OpenSession();
            if (kind == "vault.unlock" && runtime.Vault.IsUnlocked) throw new ApiFault(409, "already_unlocked");
            var operation = new Operation { Owner = owner, Kind = kind, Input = input, Upload = upload, Session = session };
            if (!_queue.Writer.TryWrite(operation)) { operation.Dispose(); throw new ApiFault(429, "operation_capacity"); }
            _operations.Add(operation.Id, operation);
            return new(operation.Id, operation.ExpiresAt);
        }
    }

    internal OperationStatus Status(PairedApplication owner, string id)
    {
        lock (_gate)
        {
            var operation = Owned(owner, id); Refresh(operation);
            return new(operation.Id, operation.Kind, operation.State, operation.ExpiresAt, operation.Error, operation.MayHaveCommitted);
        }
    }

    internal async Task<OperationResult> TakeAsync(PairedApplication owner, string id, CancellationToken token)
    {
        CredentialStoreSession session;
        lock (_gate) session = Ready(owner, id).Session!;
        // The SQLite header can change in another SDK process without immediately cancelling this instance's token.
        // Revalidate the captured store view against persistent state before the one-time delivery boundary.
        await session.Store.FindAsync(owner.Record.RpId, token);
        lock (_gate)
        {
            var operation = Ready(owner, id);
            token.ThrowIfCancellationRequested();
            var result = operation.Result!; operation.Result = null; operation.State = "consumed";
            return result;
        }
    }

    // Caller holds _gate. Recheck after the asynchronous persistent-session probe, including competing consumers.
    private Operation Ready(PairedApplication owner, string id)
    {
        var operation = Owned(owner, id); Refresh(operation);
        if (operation.State == "consumed") throw new ApiFault(410, "result_consumed");
        if (operation.State != "succeeded") throw new ApiFault(409, operation.Error ?? "result_not_ready");
        operation.Check();
        return operation;
    }

    internal void Cancel(PairedApplication owner, string id)
    {
        lock (_gate)
        {
            var operation = Owned(owner, id);
            if (operation.State == "consumed") throw new ApiFault(409, "result_consumed");
            operation.Cancelled.Cancel(); operation.State = "cancelled"; operation.Error = "cancelled"; operation.Result = null;
        }
    }

    internal async Task LockVaultAsync()
    {
        lock (_gate)
        {
            _locksInProgress++;
            foreach (var operation in _operations.Values.Where(o => o.State != "consumed"))
            { operation.Cancelled.Cancel(); operation.Result = null; operation.State = "cancelled"; operation.Error = "vault_locked"; }
        }
        // Once accepted, a caller disconnect cannot leave the requested lock incomplete.
        try { await runtime.Vault.LockAsync(CancellationToken.None); }
        finally { lock (_gate) _locksInProgress--; }
    }

    private Operation Owned(PairedApplication owner, string id)
        => _operations.TryGetValue(id, out var operation) && operation.Owner == owner ? operation : throw new ApiFault(404, "operation_not_found");

    private static void Refresh(Operation operation)
    {
        if (operation.State is "consumed" or "failed" or "cancelled" or "expired") return;
        try { operation.Check(checkSession: operation.State != "executing"); }
        catch (OperationCanceledException)
        {
            operation.Result = null;
            operation.State = operation.Deadline.IsCancellationRequested ? "expired" : "cancelled";
            operation.Error = operation.State;
        }
    }

    protected override Task ExecuteAsync(CancellationToken stoppingToken)
        => Task.WhenAll(ProcessAsync(stoppingToken), ReapAsync(stoppingToken));

    private async Task ProcessAsync(CancellationToken stoppingToken)
    {
        try
        {
            await foreach (var operation in _queue.Reader.ReadAllAsync(stoppingToken))
            {
                using var active = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken, operation.Cancelled.Token, operation.Deadline.Token, operation.Owner.Revoked);
                using var ceremony = CancellationTokenSource.CreateLinkedTokenSource(active.Token, operation.Session?.InvalidationToken ?? CancellationToken.None);
                try
                {
                    lock (_gate)
                    {
                        // Cancellation callbacks may resume this worker inline while LockVaultAsync is invalidating the queue.
                        if (_locksInProgress != 0) throw new OperationCanceledException();
                        operation.Check();
                    }
                    var result = await ExecuteOperation(operation, ceremony.Token);
                    // These operations deliberately refresh their own session after committing.
                    var refreshesSession = operation.Kind is "backup.export" or "backup.import" or "vault.unlock";
                    operation.Check(checkSession: !refreshesSession);
                    if (refreshesSession) operation.Session = runtime.Vault.OpenSession();
                    lock (_gate)
                    {
                        operation.Check(); active.Token.ThrowIfCancellationRequested();
                        operation.Result = result; operation.State = "succeeded";
                    }
                }
                catch (OperationCanceledException)
                {
                    lock (_gate) { operation.Result = null; operation.State = operation.Deadline.IsCancellationRequested ? "expired" : "cancelled"; operation.Error = operation.State; }
                }
                catch (Exception error)
                {
                    lock (_gate) { operation.Result = null; operation.State = "failed"; operation.Error = ErrorCode(error); }
                }
                finally
                {
                    if (operation.Upload is not null)
                    {
                        try { File.Delete(operation.Upload); operation.Upload = null; }
                        catch (IOException) { logger.LogWarning("Encrypted upload cleanup will be retried on restart"); }
                    }
                    lock (_gate) operation.Processed = true;
                    logger.LogInformation("Operation {OperationId} {Kind} {State}", operation.Id, operation.Kind, operation.State);
                }
            }
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested) { }
    }

    private async Task<OperationResult> ExecuteOperation(Operation operation, CancellationToken token)
    {
        if (operation.Kind is "register" or "authenticate")
        {
            LocalApproval? approval = null;
            Task<UserInteractionResult>? authorizationTask = null;
            var consent = new CallbackUserInteraction(async (request, ct) =>
            {
                approval?.Dispose();
                approval = await Ask(operation, request.UserVerification != UserVerificationRequirement.Discouraged, false, request, ct);
                return new UserInteractionResult(request.OperationId, approval.Approved, approval.Approved, false, approval.SelectedCredentialId);
            });
            var interaction = new VaultUserInteraction(runtime.Vault, consent, (_, ct) =>
            {
                ct.ThrowIfCancellationRequested();
                var password = approval?.Password;
                if (approval is not null) approval.Password = null; // Ownership transfers to VaultUserInteraction, which clears it.
                return ValueTask.FromResult(password);
            });
            async Task<UserInteractionResult> ObserveAuthorization(UserInteractionRequest request, CancellationToken ct)
            {
                var authorization = await interaction.AuthorizeAsync(request, ct);
                if (authorization.Consent && authorization.UserPresent)
                    logger.LogInformation(new EventId(1002, "LocalAuthorizationCompleted"), "Operation {OperationId} local authorization completed", operation.Id);
                return authorization;
            }
            var observed = new CallbackUserInteraction((request, ct) =>
                new ValueTask<UserInteractionResult>(authorizationTask = ObserveAuthorization(request, ct)));
            try
            {
                var client = new PasskeyClient(operation.Session!.Store, new FixedClientContextProvider(operation.Owner.Record.Origin), observed);
                var json = operation.Kind == "register" ? (await client.RegisterAsync(operation.Input, token)).ToJson()
                    : (await client.AuthenticateAsync(operation.Input, token)).ToJson();
                return new(Json: json);
            }
            finally
            {
                // Core can stop waiting immediately on cancellation. The single console worker must also join the
                // actual local interaction before another prompt starts, and before disposing its owned secrets.
                if (authorizationTask is not null)
                {
                    try { await authorizationTask; }
                    catch (Exception) { /* The ceremony already observed failure/cancellation. Always finish cleanup. */ }
                }
                approval?.Dispose();
            }
        }

        using var decision = await Ask(operation, true, operation.Kind is "backup.import" or "backup.export", null, token);
        if (!decision.Approved || decision.Password is null) throw new ApiFault(403, "not_allowed");
        if (operation.Kind == "vault.unlock")
        {
            await runtime.Vault.UnlockAsync(decision.Password, token);
            return new(Json: "{\"unlocked\":true}");
        }
        if (!await runtime.Vault.VerifyPasswordAsync(decision.Password, token)) throw new ApiFault(403, "authentication_failed");
        operation.Check();
        switch (operation.Kind)
        {
            case "credentials.read":
                var rows = await operation.Session!.Store.FindAsync(operation.Owner.Record.RpId, token);
                return new(Json: JsonSerializer.Serialize(rows.Select(c => new CredentialSummary(c.Id, c.User.Name, c.User.DisplayName,
                    c.Algorithm, c.Discoverable, c.BackupEligible, c.BackupState)), ApiJson.Options));
            case "credentials.delete":
                var deleted = await runtime.Vault.DeleteAsync(operation.Owner.Record.RpId, operation.Input, token);
                return new(Json: JsonSerializer.Serialize(new { deleted }, ApiJson.Options));
            case "backup.export":
                if (decision.BackupPassword is null) throw new ApiFault(403, "not_allowed");
                var path = runtime.NewBackupPath();
                try { await runtime.Vault.ExportBackupAsync(path, decision.Password, decision.BackupPassword, token); }
                catch (VaultException error) when (error.Error == VaultError.BackupStateNotRecorded)
                { return new(BackupPath: path, Warning: "backup_state_unconfirmed"); }
                return new(BackupPath: path);
            case "backup.import":
                if (decision.BackupPassword is null) throw new ApiFault(403, "not_allowed");
                var result = await runtime.Vault.ImportBackupAsync(operation.Upload!, decision.Password, decision.BackupPassword, token);
                return new(Json: JsonSerializer.Serialize(result, ApiJson.Options));
            default: throw new ApiFault(400, "unsupported_operation");
        }
    }

    private async ValueTask<LocalApproval> Ask(Operation operation, bool password, bool backup, UserInteractionRequest? ceremony, CancellationToken token)
    {
        operation.Check();
        lock (_gate) operation.State = "awaitingAuthorization";
        var digest = operation.Kind == "backup.import" ? operation.Input : Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(operation.Input)));
        var prompt = new LocalPrompt(operation.Id, operation.Owner.Record.Name, operation.Kind, operation.Owner.Record.RpId,
            operation.Owner.Record.Origin, digest, password, backup, operation.Kind == "backup.export", ceremony,
            operation.Kind == "credentials.delete" ? operation.Input : null);
        var approval = await runtime.Approve(prompt, token);
        try
        {
            operation.Check(); token.ThrowIfCancellationRequested();
            lock (_gate) { operation.State = "executing"; operation.Started = approval.Approved; }
            return approval;
        }
        catch { approval.Dispose(); throw; }
    }

    private async Task ReapAsync(CancellationToken token)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(5));
        try
        {
            while (await timer.WaitForNextTickAsync(token))
            {
                lock (_gate)
                    foreach (var pair in _operations.ToArray())
                    {
                        Refresh(pair.Value);
                        if (pair.Value.Processed && pair.Value.State is not ("queued" or "awaitingAuthorization" or "executing")
                            && pair.Value.Upload is null && DateTimeOffset.UtcNow > pair.Value.ExpiresAt.AddSeconds(30))
                        { _operations.Remove(pair.Key); pair.Value.Dispose(); }
                    }
            }
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested) { }
    }

    internal static string ErrorCode(Exception error) => error switch
    {
        ApiFault fault => fault.Code,
        VaultException vault => vault.Error switch
        {
            VaultError.Locked => "vault_locked", VaultError.SessionChanged => "session_changed", VaultError.AuthenticationFailed => "authentication_failed",
            VaultError.RateLimited => "rate_limited", VaultError.BackupConflict => "backup_conflict", VaultError.UpgradeRequired => "upgrade_required", _ => "invalid_vault_or_backup"
        },
        PasskeyException passkey => passkey.Error switch
        {
            PasskeyError.NotAllowed => "not_allowed", PasskeyError.NoCredentials => "no_credentials", PasskeyError.CredentialExcluded => "credential_excluded",
            PasskeyError.UnsupportedAlgorithm => "unsupported_algorithm", _ => "invalid_webauthn_request"
        },
        _ => "operation_failed"
    };

    public override void Dispose()
    {
        base.Dispose();
        foreach (var operation in _operations.Values) { if (operation.Upload is not null) File.Delete(operation.Upload); operation.Dispose(); }
    }
}
