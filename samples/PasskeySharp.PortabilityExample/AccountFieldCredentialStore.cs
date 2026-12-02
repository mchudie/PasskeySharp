using PasskeySharp.Core;

namespace PasskeySharp.PortabilityExample;

/// <summary>将一个账号的未加密 PasskeyData 字段接入 SDK；每次业务操作读取新快照后创建此适配器。</summary>
/// <remarks>持久化回调必须原子比较旧字段并提交新字段，成功提交后才能返回 true。
/// 本类不提供保险库锁定或 UV，也不自动保护字段；业务可在回调边界使用自己的加密。</remarks>
public sealed class AccountFieldCredentialStore : ICredentialStore
{
    private readonly string _rpId;
    private readonly Func<string?, string, CancellationToken, ValueTask<bool>>? _saveIfCurrent;
    private readonly SemaphoreSlim _gate = new(1, 1);
    private string? _value;

    /// <summary>省略保存回调可创建只用于认证的只读适配器；空字符串按缺少凭据处理。</summary>
    public AccountFieldCredentialStore(string rpId, string? value,
        Func<string?, string, CancellationToken, ValueTask<bool>>? saveIfCurrent = null)
    {
        ArgumentException.ThrowIfNullOrEmpty(rpId);
        // Keep the exact stored value for compare-and-save, including a legacy empty string.
        _rpId = rpId; _value = value; _saveIfCurrent = saveIfCurrent;
        if (!string.IsNullOrEmpty(_value)) { using var source = Decode(_value); }
    }

    /// <summary>本次操作已确认持久化的字段值；普通认证不改变它。</summary>
    public string? Value => Volatile.Read(ref _value);

    public ValueTask<IReadOnlyList<CredentialInfo>> FindAsync(string rpId, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested(); var value = Value;
        if (rpId != _rpId || string.IsNullOrEmpty(value)) return ValueTask.FromResult<IReadOnlyList<CredentialInfo>>([]);
        using var source = Decode(value);
        return ValueTask.FromResult<IReadOnlyList<CredentialInfo>>([source.Info]);
    }
    public ValueTask<CredentialSource?> ReadAsync(string rpId, string credentialId, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested(); var value = Value;
        if (rpId != _rpId || string.IsNullOrEmpty(value)) return ValueTask.FromResult<CredentialSource?>(null);
        var source = Decode(value);
        if (source.Info.Id == credentialId) return ValueTask.FromResult<CredentialSource?>(source);
        source.Dispose(); return ValueTask.FromResult<CredentialSource?>(null);
    }

    /// <summary>注册保存：原子处理排除列表和同账号替换；持久化失败不返回注册成功。</summary>
    public async ValueTask SaveAsync(CredentialSource credential, IReadOnlyList<string> excludedCredentialIds, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(credential); ArgumentNullException.ThrowIfNull(excludedCredentialIds);
        cancellationToken.ThrowIfCancellationRequested();
        if (credential.Info.RpId != _rpId) throw Conflict();
        var next = PasskeyData.SerializeUnencrypted(credential);
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var previous = _value;
            if (!string.IsNullOrEmpty(previous))
            {
                using var old = Decode(previous);
                if (excludedCredentialIds.Contains(old.Info.Id)) throw new PasskeyException(PasskeyError.CredentialExcluded, "Credential excluded.");
                if (old.Info.Id == credential.Info.Id || !old.Info.Discoverable || !credential.Info.Discoverable
                    || !old.Info.User.UserHandle.AsSpan().SequenceEqual(credential.Info.User.UserHandle)) throw Conflict();
            }
            await Commit(previous, next, cancellationToken).ConfigureAwait(false);
        }
        finally { _gate.Release(); }
    }

    /// <summary>完整导入：空字段写入，相同凭据幂等，其他现有凭据拒绝；不自动改变 BS。</summary>
    public async ValueTask<bool> ImportAsync(string data, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested(); using var incoming = Decode(data);
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var previous = _value;
            if (!string.IsNullOrEmpty(previous))
            {
                using var existing = Decode(previous);
                var a = existing.Info; var b = incoming.Info;
                if (a.Id != b.Id || a.Algorithm != b.Algorithm || a.Discoverable != b.Discoverable
                    || a.User.Name != b.User.Name || a.User.DisplayName != b.User.DisplayName
                    || !a.User.UserHandle.AsSpan().SequenceEqual(b.User.UserHandle)
                    || !existing.ExportSubjectPublicKeyInfo().AsSpan().SequenceEqual(incoming.ExportSubjectPublicKeyInfo())) throw Conflict();
                return false; // Preserve the stored representation and locally known BS.
            }
            await Commit(previous, data, cancellationToken).ConfigureAwait(false); return true;
        }
        finally { _gate.Release(); }
    }
    private async ValueTask Commit(string? previous, string next, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        if (_saveIfCurrent is null) throw new InvalidOperationException("This account-field store is read-only.");
        if (!await _saveIfCurrent(previous, next, token).ConfigureAwait(false))
            throw new PasskeyException(PasskeyError.CredentialChanged, "Account field changed before commit.");
        Volatile.Write(ref _value, next); // A late cancellation does not undo an already committed field.
    }
    private CredentialSource Decode(string data)
    {
        var source = PasskeyData.DeserializeUnencrypted(data);
        if (source.Info.RpId == _rpId) return source;
        source.Dispose(); throw Conflict();
    }
    private static PasskeyException Conflict() => new(PasskeyError.InvalidCredential, "Account credential identity conflicts with the requested operation.");
}
