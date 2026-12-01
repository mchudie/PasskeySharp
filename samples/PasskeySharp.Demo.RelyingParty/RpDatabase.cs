using System.Security.Cryptography;
using System.Text;
using Fido2NetLib;
using Fido2NetLib.Objects;
using Microsoft.Data.Sqlite;

namespace PasskeySharp.Demo.RelyingParty;

internal sealed class RpDatabase
{
    private readonly string _connectionString;
    internal RpDatabase(string path)
    {
        _connectionString = new SqliteConnectionStringBuilder { DataSource = path, Mode = SqliteOpenMode.ReadWriteCreate, Pooling = false, DefaultTimeout = 5 }.ToString();
        using var connection = Connect();
        using var command = connection.CreateCommand();
        command.CommandText = """
            PRAGMA journal_mode=WAL;
            CREATE TABLE IF NOT EXISTS sessions (id TEXT PRIMARY KEY, expires INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS users (id BLOB PRIMARY KEY, name TEXT UNIQUE NOT NULL, owner_session TEXT NOT NULL, registered INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS credentials (id BLOB PRIMARY KEY, user_id BLOB NOT NULL, public_key BLOB NOT NULL, sign_count INTEGER NOT NULL, be INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS ceremonies (id TEXT PRIMARY KEY, session_id TEXT NOT NULL, kind TEXT NOT NULL, user_id BLOB NULL, options TEXT NOT NULL, expires INTEGER NOT NULL, used INTEGER NOT NULL);
            """;
        command.ExecuteNonQuery();
    }
    private SqliteConnection Connect()
    {
        var connection = new SqliteConnection(_connectionString);
        connection.Open();
        using var command = connection.CreateCommand();
        command.CommandText = "PRAGMA synchronous=FULL; PRAGMA foreign_keys=ON;";
        command.ExecuteNonQuery();
        return connection;
    }

    internal static string SessionHash(string id) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(id)));
    internal string NewSession(string token)
    {
        var hash = SessionHash(token);
        using var connection = Connect();
        using var command = connection.CreateCommand();
        command.CommandText = "INSERT INTO sessions(id,expires) VALUES($id,$expires);";
        command.Parameters.AddWithValue("$id", hash);
        command.Parameters.AddWithValue("$expires", DateTimeOffset.UtcNow.AddHours(1).ToUnixTimeMilliseconds());
        command.ExecuteNonQuery();
        return hash;
    }
    internal bool HasSession(string hash)
    {
        using var connection = Connect();
        using var command = connection.CreateCommand();
        command.CommandText = "SELECT count(*) FROM sessions WHERE id=$id AND expires>$now;";
        command.Parameters.AddWithValue("$id", hash);
        command.Parameters.AddWithValue("$now", DateTimeOffset.UtcNow.ToUnixTimeMilliseconds());
        return (long)command.ExecuteScalar()! == 1;
    }

    internal Fido2User RegistrationUser(string name, string session, string? authenticatedUser)
    {
        if (string.IsNullOrWhiteSpace(name) || name.Length > 100 || name.Any(char.IsControl)) throw new DemoException(400, "Invalid account name.");
        using var connection = Connect();
        using var transaction = connection.BeginTransaction(deferred: false);
        using var find = connection.CreateCommand();
        find.Transaction = transaction;
        find.CommandText = "SELECT id,owner_session,registered FROM users WHERE name=$name;";
        find.Parameters.AddWithValue("$name", name);
        byte[]? id = null;
        using (var reader = find.ExecuteReader())
        {
            if (reader.Read())
            {
                id = (byte[])reader[0];
                var owned = reader.GetInt64(2) == 0 ? reader.GetString(1) == session
                    : authenticatedUser == Convert.ToBase64String(id);
                if (!owned) throw new DemoException(403, "Sign in before adding another credential to an existing account.");
            }
        }
        if (id is null)
        {
            id = RandomNumberGenerator.GetBytes(32);
            using var insert = connection.CreateCommand();
            insert.Transaction = transaction;
            insert.CommandText = "INSERT INTO users(id,name,owner_session,registered) VALUES($id,$name,$session,0);";
            insert.Parameters.AddWithValue("$id", id); insert.Parameters.AddWithValue("$name", name); insert.Parameters.AddWithValue("$session", session);
            insert.ExecuteNonQuery();
        }
        transaction.Commit();
        return new Fido2User { Id = id, Name = name, DisplayName = name };
    }
    internal Fido2User? FindUser(string name)
    {
        using var connection = Connect();
        using var command = connection.CreateCommand();
        command.CommandText = "SELECT id,name FROM users WHERE name=$name AND registered=1;";
        command.Parameters.AddWithValue("$name", name);
        using var reader = command.ExecuteReader();
        return reader.Read() ? new Fido2User { Id = (byte[])reader[0], Name = reader.GetString(1), DisplayName = reader.GetString(1) } : null;
    }
    internal List<PublicKeyCredentialDescriptor> Credentials(byte[] user)
    {
        using var connection = Connect();
        using var command = connection.CreateCommand();
        command.CommandText = "SELECT id FROM credentials WHERE user_id=$user;";
        command.Parameters.AddWithValue("$user", user);
        using var reader = command.ExecuteReader();
        var result = new List<PublicKeyCredentialDescriptor>();
        while (reader.Read()) result.Add(new PublicKeyCredentialDescriptor((byte[])reader[0]));
        return result;
    }
    internal bool CredentialExists(byte[] id) => FindCredential(id) is not null;
    internal StoredCredential? FindCredential(byte[] id)
    {
        using var connection = Connect();
        using var command = connection.CreateCommand();
        command.CommandText = "SELECT c.id,c.user_id,c.public_key,c.sign_count,c.be,u.name FROM credentials c JOIN users u ON c.user_id=u.id WHERE c.id=$id;";
        command.Parameters.AddWithValue("$id", id);
        using var reader = command.ExecuteReader();
        return reader.Read() ? new StoredCredential((byte[])reader[0], (byte[])reader[1], (byte[])reader[2],
            checked((uint)reader.GetInt64(3)), reader.GetInt64(4) != 0, reader.GetString(5)) : null;
    }

    internal string AddCeremony(string session, string kind, byte[]? user, string options, TimeSpan lifetime)
    {
        var id = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
        using var connection = Connect();
        using var command = connection.CreateCommand();
        command.CommandText = "INSERT INTO ceremonies(id,session_id,kind,user_id,options,expires,used) VALUES($id,$session,$kind,$user,$options,$expires,0);";
        command.Parameters.AddWithValue("$id", id); command.Parameters.AddWithValue("$session", session); command.Parameters.AddWithValue("$kind", kind);
        command.Parameters.AddWithValue("$user", (object?)user ?? DBNull.Value); command.Parameters.AddWithValue("$options", options);
        command.Parameters.AddWithValue("$expires", DateTimeOffset.UtcNow.Add(lifetime).ToUnixTimeMilliseconds());
        command.ExecuteNonQuery();
        return id;
    }
    internal Ceremony Consume(string id, string session, string kind)
    {
        using var connection = Connect();
        using var command = connection.CreateCommand();
        command.CommandText = """
            UPDATE ceremonies SET used=1 WHERE id=$id AND session_id=$session AND kind=$kind AND used=0 AND expires>$now
            RETURNING options,user_id;
            """;
        command.Parameters.AddWithValue("$id", id); command.Parameters.AddWithValue("$session", session); command.Parameters.AddWithValue("$kind", kind);
        command.Parameters.AddWithValue("$now", DateTimeOffset.UtcNow.ToUnixTimeMilliseconds());
        using var reader = command.ExecuteReader();
        if (!reader.Read()) throw new DemoException(400, "Ceremony is unavailable, expired, used, or belongs to another session.");
        return new Ceremony(reader.GetString(0), reader.IsDBNull(1) ? null : (byte[])reader[1]);
    }
    internal void Save(RegisteredPublicKeyCredential credential)
    {
        using var connection = Connect();
        using var transaction = connection.BeginTransaction(deferred: false);
        using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = """
            INSERT INTO credentials(id,user_id,public_key,sign_count,be) VALUES($id,$user,$key,$counter,$be);
            UPDATE users SET registered=1 WHERE id=$user;
            """;
        command.Parameters.AddWithValue("$id", credential.Id); command.Parameters.AddWithValue("$user", credential.User.Id);
        command.Parameters.AddWithValue("$key", credential.PublicKey); command.Parameters.AddWithValue("$counter", (long)credential.SignCount);
        command.Parameters.AddWithValue("$be", credential.IsBackupEligible ? 1 : 0);
        command.ExecuteNonQuery();
        transaction.Commit();
    }
    internal void UpdateCounter(byte[] id, uint value)
    {
        using var connection = Connect();
        using var command = connection.CreateCommand();
        command.CommandText = "UPDATE credentials SET sign_count=$value WHERE id=$id;";
        command.Parameters.AddWithValue("$id", id); command.Parameters.AddWithValue("$value", (long)value);
        command.ExecuteNonQuery();
    }
}
internal sealed record StoredCredential(byte[] Id, byte[] UserId, byte[] PublicKey, uint Counter, bool BackupEligible, string Name);
internal sealed record Ceremony(string Options, byte[]? UserId);
internal sealed class DemoException(int status, string message) : Exception(message)
{
    internal int Status { get; } = status;
}
