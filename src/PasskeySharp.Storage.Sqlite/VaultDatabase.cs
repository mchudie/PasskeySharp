using Microsoft.Data.Sqlite;

namespace PasskeySharp.Storage.Sqlite;

internal sealed class VaultDatabase(string path, SqliteVaultOptions options)
{
    internal const int MaximumRecords = 4096;
    internal const string Schema = """
        CREATE TABLE vault_header (id INTEGER PRIMARY KEY CHECK(id=1), header BLOB NOT NULL);
        CREATE TABLE credentials (record_id BLOB PRIMARY KEY NOT NULL, metadata BLOB NOT NULL, secret BLOB NOT NULL);
        PRAGMA user_version=1;
        """;

    internal SqliteConnection Connect()
    {
        if (!File.Exists(path)) throw new FileNotFoundException("Vault file is missing.", path);
        if (new FileInfo(path).Length > 64 * 1024 * 1024) throw VaultHeader.Invalid();
        var connection = new SqliteConnection(new SqliteConnectionStringBuilder
        {
            DataSource = path, Mode = options.ReadOnly ? SqliteOpenMode.ReadOnly : SqliteOpenMode.ReadWrite,
            Cache = SqliteCacheMode.Private, Pooling = false, DefaultTimeout = options.BusyTimeoutSeconds
        }.ToString());
        try
        {
            connection.Open();
            using var command = connection.CreateCommand();
            command.CommandText = "PRAGMA trusted_schema=OFF; PRAGMA foreign_keys=ON; PRAGMA synchronous=FULL;";
            command.ExecuteNonQuery();
            if (options.MaximumPagesForTesting is int maximum)
            {
                if (maximum is < 4 or > 64) throw new InvalidOperationException("Invalid internal test page limit.");
                command.CommandText = "PRAGMA max_page_count=" + maximum.ToString(System.Globalization.CultureInfo.InvariantCulture) + ";";
                command.ExecuteNonQuery();
            }
            return connection;
        }
        catch { connection.Dispose(); throw; }
    }

    internal static VaultHeader ReadHeader(SqliteConnection connection, SqliteTransaction? transaction = null)
    {
        using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = "SELECT header, length(header), typeof(header) FROM vault_header WHERE id=1;";
        using var reader = command.ExecuteReader();
        if (!reader.Read() || reader.GetInt64(1) != VaultHeader.Length || reader.GetString(2) != "blob") throw VaultHeader.Invalid();
        return new VaultHeader((byte[])reader.GetValue(0));
    }

    internal static List<(byte[] Id, byte[] Metadata)> ReadMetadata(SqliteConnection connection, SqliteTransaction transaction)
    {
        using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = "SELECT record_id, metadata, length(record_id), length(metadata), length(secret), typeof(record_id), typeof(metadata), typeof(secret) FROM credentials LIMIT 4097;";
        using var reader = command.ExecuteReader();
        var result = new List<(byte[], byte[])>();
        while (reader.Read())
        {
            if (result.Count == MaximumRecords || reader.GetInt64(2) != 32 || reader.GetInt64(3) is < 29 or > 4125
                || reader.GetInt64(4) is < 29 or > 1053 || reader.GetString(5) != "blob" || reader.GetString(6) != "blob" || reader.GetString(7) != "blob")
                throw VaultHeader.Invalid();
            result.Add(((byte[])reader.GetValue(0), (byte[])reader.GetValue(1)));
        }
        return result;
    }

    internal static void SetHeader(SqliteConnection connection, SqliteTransaction transaction, VaultHeader header, bool insert)
    {
        using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = insert ? "INSERT INTO vault_header(id,header) VALUES(1,$header);" : "UPDATE vault_header SET header=$header WHERE id=1;";
        command.Parameters.AddWithValue("$header", header.Bytes);
        if (command.ExecuteNonQuery() != 1) throw VaultHeader.Invalid();
    }
}
