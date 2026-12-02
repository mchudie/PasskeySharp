using System.Security.Cryptography;
using System.Text;
using Microsoft.Data.Sqlite;
using PasskeySharp.Storage.Sqlite;

namespace PasskeySharp.Storage.Tests;

// Test-only decryption oracle. Marker buffers are never written to disk or included in assertion messages.
internal sealed class SecretScan : IDisposable
{
    private readonly List<byte[]> _markers = [];

    internal SecretScan(VaultFixture fixture)
    {
        AddPassword(fixture.Password);
        using var connection = new SqliteConnection(new SqliteConnectionStringBuilder
        { DataSource = fixture.Path, Mode = SqliteOpenMode.ReadWrite, Pooling = false }.ToString());
        connection.Open();
        var header = VaultDatabase.ReadHeader(connection);
        var dataKey = header.Unwrap(fixture.Password, TestContext.Current.CancellationToken);
        try
        {
            using var command = connection.CreateCommand();
            command.CommandText = "SELECT record_id,metadata,secret FROM credentials;";
            using var reader = command.ExecuteReader();
            while (reader.Read())
            {
                var id = (byte[])reader[0]; var metadata = (byte[])reader[1]; var secret = (byte[])reader[2];
                byte[] aad = [.. "PasskeySharp.Credential.v1/private-key\0"u8, .. "PasskeySharp.Sqlite.Record.v1\0"u8,
                    .. header.VaultId, .. id, .. SHA256.HashData(metadata)];
                var key = new byte[secret.Length - 29];
                _markers.Add(key);
                using (var cipher = new AesGcm(dataKey, 16))
                    cipher.Decrypt(secret.AsSpan(1, 12), secret.AsSpan(29), secret.AsSpan(13, 16), key, aad);
                using var validated = PasskeySharp.Core.CredentialSource.FromProtectedStorage(new(metadata, secret), dataKey,
                    [.. "PasskeySharp.Sqlite.Record.v1\0"u8, .. header.VaultId, .. id]);
                if (validated.Info.Algorithm == -8) _markers.Add(key[^32..]);
                else if (validated.Info.Algorithm == -7)
                {
                    using var ec = ECDsa.Create(); ec.ImportPkcs8PrivateKey(key, out _);
                    _markers.Add(ec.ExportParameters(true).D!);
                }
                else if (validated.Info.Algorithm == -257)
                {
                    using var rsa = RSA.Create(); rsa.ImportPkcs8PrivateKey(key, out _);
                    var parameters = rsa.ExportParameters(true);
                    _markers.AddRange([parameters.D!, parameters.P!, parameters.Q!, parameters.DP!, parameters.DQ!, parameters.InverseQ!]);
                }
                _markers.Add(Encoding.ASCII.GetBytes(Convert.ToBase64String(key)));
                _markers.Add(Encoding.ASCII.GetBytes(System.Buffers.Text.Base64Url.EncodeToString(key)));
            }
        }
        catch { Dispose(); throw; }
        finally { CryptographicOperations.ZeroMemory(dataKey); }
    }

    internal void AddPassword(char[] password)
    {
        _markers.Add(Encoding.UTF8.GetBytes(password));
        _markers.Add(Encoding.Unicode.GetBytes(password));
    }

    internal async Task CheckDirectory(string path, CancellationToken token)
    {
        var files = Directory.GetFiles(path, "*", SearchOption.AllDirectories);
        foreach (var file in files)
        {
            await using var input = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 4096, useAsync: true);
            using var copy = new MemoryStream();
            await input.CopyToAsync(copy, token);
            Check(copy.ToArray());
        }
        await File.WriteAllTextAsync(Path.Combine(path, "secret-scan.json"), System.Text.Json.JsonSerializer.Serialize(new
        {
            scannedFiles = files.Select(p => Path.GetRelativePath(path, p)).Order().ToArray(),
            markerTypes = new[] { "password UTF-8/UTF-16LE", "PKCS#8 raw/base64/base64url" },
            matches = 0
        }, new System.Text.Json.JsonSerializerOptions { WriteIndented = true }), token);
    }

    internal void Check(byte[] content)
    {
        foreach (var marker in _markers)
            Assert.True(content.AsSpan().IndexOf(marker) < 0, "A captured artifact contains a private-key or password marker.");
    }
    public void Dispose() { foreach (var marker in _markers) CryptographicOperations.ZeroMemory(marker); }
}
