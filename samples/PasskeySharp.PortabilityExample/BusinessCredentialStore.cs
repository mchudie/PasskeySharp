using Microsoft.Data.Sqlite;
using PasskeySharp.Core;

namespace PasskeySharp.PortabilityExample;

// A small, intentionally transparent business-store example. The ONLY credential column is PasskeyData.
// Default contents are UNENCRYPTED. Supply both codecs to use application-owned or SDK protection.
public sealed class BusinessCredentialStore : ICredentialStore
{
    private readonly string _connectionString;
    private readonly Func<CredentialSource, string> _serialize;
    private readonly Func<string, CredentialSource> _deserialize;
    private const int Capacity = 4096;
    private sealed record Row(long Id, string Data, CredentialInfo Info, byte[] PublicKey);

    public BusinessCredentialStore(string path, Func<CredentialSource, string>? serialize = null,
        Func<string, CredentialSource>? deserialize = null)
    {
        if ((serialize is null) != (deserialize is null)) throw new ArgumentException("Supply both codecs.");
        _serialize = serialize ?? PasskeyData.SerializeUnencrypted;
        _deserialize = deserialize ?? PasskeyData.DeserializeUnencrypted;
        SQLitePCL.Batteries_V2.Init();
        var full = Path.GetFullPath(path); Directory.CreateDirectory(Path.GetDirectoryName(full)!);
        _connectionString = new SqliteConnectionStringBuilder { DataSource = full, Pooling = false }.ToString();
        using var connection = Connect(); using var command = connection.CreateCommand();
        command.CommandText = "CREATE TABLE IF NOT EXISTS passkeys (Id INTEGER PRIMARY KEY, PasskeyData TEXT NOT NULL);";
        command.ExecuteNonQuery();
    }

    private SqliteConnection Connect() { var c = new SqliteConnection(_connectionString); c.Open(); return c; }
    private Row Decode(long id, string data)
    {
        using var source = _deserialize(data);
        return new(id, data, source.Info, source.ExportSubjectPublicKeyInfo());
    }
    private List<Row> Rows(SqliteConnection connection, SqliteTransaction? transaction, CancellationToken token)
    {
        using var command = connection.CreateCommand(); command.Transaction = transaction;
        command.CommandText = "SELECT Id, length(PasskeyData), PasskeyData FROM passkeys ORDER BY Id LIMIT 4097;";
        using var reader = command.ExecuteReader(); var result = new List<Row>();
        while (reader.Read())
        {
            token.ThrowIfCancellationRequested();
            if (result.Count == Capacity || reader.GetInt64(1) > PasskeyData.MaximumTextLength) throw new InvalidDataException("Business store limit exceeded.");
            result.Add(Decode(reader.GetInt64(0), reader.GetString(2)));
        }
        return result;
    }

    public ValueTask<IReadOnlyList<CredentialInfo>> FindAsync(string rpId, CancellationToken cancellationToken = default)
    {
        using var c = Connect();
        IReadOnlyList<CredentialInfo> rows = Rows(c, null, cancellationToken).Where(r => r.Info.RpId == rpId).Select(r => r.Info).ToArray();
        return ValueTask.FromResult(rows);
    }
    public ValueTask<CredentialSource?> ReadAsync(string rpId, string credentialId, CancellationToken cancellationToken = default)
    {
        using var c = Connect(); var row = Rows(c, null, cancellationToken).SingleOrDefault(r => r.Info.RpId == rpId && r.Info.Id == credentialId);
        return ValueTask.FromResult(row is null ? null : _deserialize(row.Data));
    }
    public ValueTask SaveAsync(CredentialSource credential, IReadOnlyList<string> excludedCredentialIds, CancellationToken cancellationToken = default)
    {
        if (excludedCredentialIds.Count > 64) throw new ArgumentException("Too many excludes.");
        var data = _serialize(credential); var incoming = Decode(0, data);
        if (!Same(incoming, new Row(0, "", credential.Info, credential.ExportSubjectPublicKeyInfo()))) throw new InvalidDataException("Codec changed credential identity.");
        using var c = Connect(); using var transaction = c.BeginTransaction(deferred: false);
        var rows = Rows(c, transaction, cancellationToken);
        if (rows.Any(r => r.Info.RpId == incoming.Info.RpId && excludedCredentialIds.Contains(r.Info.Id)))
            throw new PasskeyException(PasskeyError.CredentialExcluded, "Credential excluded.");
        if (rows.Any(r => r.Info.Id == incoming.Info.Id)) throw Conflict();
        var replaced = incoming.Info.Discoverable ? rows.Where(r => SameAccount(r, incoming)).ToArray() : [];
        CheckCapacity(rows.Where(r => !replaced.Contains(r)).ToList(), incoming);
        foreach (var row in replaced)
        {
            using var delete = c.CreateCommand(); delete.Transaction = transaction;
            delete.CommandText = "DELETE FROM passkeys WHERE Id=$id;"; delete.Parameters.AddWithValue("$id", row.Id); delete.ExecuteNonQuery();
        }
        Insert(c, transaction, data);
        cancellationToken.ThrowIfCancellationRequested(); transaction.Commit(); // Registration cannot return success before this commits.
        return ValueTask.CompletedTask;
    }

    public IReadOnlyList<string> Export(CancellationToken cancellationToken = default)
    {
        using var c = Connect(); using var tx = c.BeginTransaction();
        return Rows(c, tx, cancellationToken).Select(r => r.Data).ToArray();
    }

    // Import is intentionally separate from registration SaveAsync: it never replaces an account's newer credential.
    public (int Added, int AlreadyPresent) Import(IEnumerable<string> values, CancellationToken cancellationToken = default)
    {
        var incoming = new List<Row>();
        foreach (var data in values)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (incoming.Count == Capacity || data.Length > PasskeyData.MaximumTextLength) throw new InvalidDataException("Import limit exceeded.");
            incoming.Add(Decode(0, data));
        }
        using var c = Connect(); using var tx = c.BeginTransaction(deferred: false);
        var rows = Rows(c, tx, cancellationToken); var added = 0; var present = 0;
        foreach (var item in incoming)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var existing = rows.SingleOrDefault(r => r.Info.Id == item.Info.Id);
            if (existing is not null)
            {
                if (!Same(existing, item)) throw Conflict();
                present++; continue; // Keep the exact existing value, including local BS.
            }
            if (rows.Any(r => SameAccount(r, item))) throw Conflict();
            CheckCapacity(rows, item); Insert(c, tx, item.Data); rows.Add(item); added++;
        }
        cancellationToken.ThrowIfCancellationRequested(); tx.Commit(); return (added, present);
    }

    private static bool SameAccount(Row a, Row b) => a.Info.Discoverable && b.Info.Discoverable && a.Info.RpId == b.Info.RpId
        && a.Info.User.UserHandle.AsSpan().SequenceEqual(b.Info.User.UserHandle);
    private static bool Same(Row a, Row b) => a.Info.Id == b.Info.Id && a.Info.RpId == b.Info.RpId && a.Info.Algorithm == b.Info.Algorithm
        && a.Info.Discoverable == b.Info.Discoverable && a.Info.User.Name == b.Info.User.Name && a.Info.User.DisplayName == b.Info.User.DisplayName
        && a.Info.User.UserHandle.AsSpan().SequenceEqual(b.Info.User.UserHandle) && a.PublicKey.AsSpan().SequenceEqual(b.PublicKey);
    private static void CheckCapacity(List<Row> rows, Row item)
    {
        if (rows.Count >= Capacity || rows.Count(r => r.Info.RpId == item.Info.RpId) >= 1024) throw new InvalidDataException("Credential capacity exceeded.");
    }
    private static void Insert(SqliteConnection c, SqliteTransaction tx, string data)
    {
        using var command = c.CreateCommand(); command.Transaction = tx;
        command.CommandText = "INSERT INTO passkeys(PasskeyData) VALUES($data);"; command.Parameters.AddWithValue("$data", data); command.ExecuteNonQuery();
    }
    private static InvalidDataException Conflict() => new("Credential identity or discoverable account conflict. Nothing was imported.");
}
