using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using Microsoft.Data.Sqlite;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using PasskeySharp.Core;
using PasskeySharp.Storage.Sqlite;
using PasskeySharp.WebAuthn;

namespace PasskeySharp.Storage.Tests;

public sealed class VaultSecurityTests
{
    private static CancellationToken Token => TestContext.Current.CancellationToken;
    private static SqliteConnection Connect(string path)
    {
        var connection = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = path, Mode = SqliteOpenMode.ReadWrite, Pooling = false }.ToString());
        connection.Open();
        return connection;
    }

    [Fact]
    public async Task DatabaseAndWalContainNeitherPrivateKeyNorPasswordNorAccountMetadata()
    {
        await using var f = await VaultFixture.Create();
        using var keeper = Connect(f.Path);
        var rp = new RpFixture();
        var response = await f.Client().RegisterAsync(rp.Creation().ToJson(), Token);
        var header = VaultDatabase.ReadHeader(keeper);
        var dataKey = header.Unwrap(f.Password, TestContext.Current.CancellationToken);
        byte[] privateKey = [];
        try
        {
            using var command = keeper.CreateCommand();
            command.CommandText = "SELECT record_id,metadata,secret FROM credentials;";
            using var reader = command.ExecuteReader();
            Assert.True(reader.Read());
            var recordId = (byte[])reader[0]; var metadata = (byte[])reader[1]; var secret = (byte[])reader[2];
            var context = new byte[] { }.Concat("PasskeySharp.Sqlite.Record.v1\0"u8.ToArray()).Concat(header.VaultId).Concat(recordId).ToArray();
            var aad = "PasskeySharp.Credential.v1/private-key\0"u8.ToArray().Concat(context).Concat(SHA256.HashData(metadata)).ToArray();
            privateKey = new byte[secret.Length - 29];
            using (var cipher = new AesGcm(dataKey, 16))
                cipher.Decrypt(secret.AsSpan(1, 12), secret.AsSpan(29), secret.AsSpan(13, 16), privateKey, aad);
            using var validated = CredentialSource.FromProtectedStorage(new(metadata, secret), dataKey, context);
            reader.Close();
            var passwordBytes = Encoding.UTF8.GetBytes(f.Password);
            var base64Key = Encoding.ASCII.GetBytes(Convert.ToBase64String(privateKey));
            try
            {
                var files = Directory.GetFiles(f.DirectoryPath, "vault.db*");
                Assert.Contains(files, p => p.EndsWith("-wal", StringComparison.Ordinal));
                foreach (var file in files)
                {
                    await using var input = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 4096, useAsync: true);
                    using var copy = new MemoryStream();
                    await input.CopyToAsync(copy, Token);
                    var bytes = copy.ToArray();
                    foreach (var forbidden in new[] { privateKey, base64Key, passwordBytes, Encoding.UTF8.GetBytes(rp.User.Name),
                        Encoding.UTF8.GetBytes(rp.User.DisplayName), Encoding.UTF8.GetBytes("example.com"), Encoding.ASCII.GetBytes(response.Id) })
                        Assert.True(bytes.AsSpan().IndexOf(forbidden) < 0, "A vault artifact contains plaintext secret or account data.");
                }
            }
            finally { CryptographicOperations.ZeroMemory(passwordBytes); CryptographicOperations.ZeroMemory(base64Key); }
            using var scanner = new SecretScan(f);
            f.Vault.WriteObserver = phase => { if (phase == VaultWritePhase.BeforeCommit) throw new IOException("Injected write failure."); };
            var error = await Assert.ThrowsAsync<IOException>(() => f.Client().RegisterAsync(rp.Creation().ToJson(), Token));
            f.Vault.WriteObserver = null;
            scanner.Check(Encoding.UTF8.GetBytes(error.ToString()));
            scanner.Check(Encoding.UTF8.GetBytes(response.ToJson()));
            await scanner.CheckDirectory(f.DirectoryPath, Token);
        }
        finally { CryptographicOperations.ZeroMemory(privateKey); CryptographicOperations.ZeroMemory(dataKey); }
    }

    [Theory]
    [InlineData("metadata")]
    [InlineData("secret")]
    [InlineData("record_id")]
    [InlineData("metadata-tag")]
    [InlineData("secret-tag")]
    public async Task AlteredCiphertextOrRecordBindingIsRejected(string mutation)
    {
        var column = mutation.Split('-')[0];
        await using var f = await VaultFixture.Create();
        var rp = new RpFixture();
        var created = await f.Client().RegisterAsync(rp.Creation().ToJson(), Token);
        using (var connection = Connect(f.Path))
        {
            using var read = connection.CreateCommand();
            read.CommandText = "SELECT " + column + " FROM credentials;"; // Test constant, not user input.
            var bytes = (byte[])read.ExecuteScalar()!;
            bytes[mutation.EndsWith("-tag", StringComparison.Ordinal) ? 13 : bytes.Length - 1] ^= 1;
            using var write = connection.CreateCommand();
            write.CommandText = "UPDATE credentials SET " + column + "=$bytes;";
            write.Parameters.AddWithValue("$bytes", bytes); write.ExecuteNonQuery();
        }
        if (column == "secret") Assert.Single(await f.Vault.FindAsync("example.com", Token)); // Metadata query never opens private-key ciphertext.
        var error = await Assert.ThrowsAsync<VaultException>(() => f.Vault.ReadAsync("example.com", created.Id, Token).AsTask());
        Assert.Equal(VaultError.InvalidFormat, error.Error);
        Assert.False(f.Vault.IsUnlocked);
    }

    [Theory]
    [InlineData("salt")]
    [InlineData("kdf")]
    [InlineData("version")]
    public async Task HeaderTamperingOrUnboundedKdfNeverStartsAnAuthenticatedSession(string change)
    {
        await using var f = await VaultFixture.Create();
        await f.Vault.DisposeAsync();
        using (var connection = Connect(f.Path))
        {
            var header = VaultDatabase.ReadHeader(connection).Bytes;
            if (change == "salt") header[44] ^= 1;
            if (change == "kdf") BinaryPrimitives.WriteInt32BigEndian(header.AsSpan(24, 4), int.MaxValue);
            if (change == "version") header[7] = 99;
            using var command = connection.CreateCommand();
            command.CommandText = "UPDATE vault_header SET header=$header WHERE id=1;";
            command.Parameters.AddWithValue("$header", header); command.ExecuteNonQuery();
        }
        if (change == "salt")
        {
            await using var opened = await SqliteCredentialStore.OpenAsync(f.Path, cancellationToken: Token);
            var error = await Assert.ThrowsAsync<VaultException>(() => opened.UnlockAsync(f.Password, Token));
            Assert.Equal(VaultError.AuthenticationFailed, error.Error);
            Assert.False(opened.IsUnlocked);
        }
        else
        {
            var error = await Assert.ThrowsAsync<VaultException>(() => SqliteCredentialStore.OpenAsync(f.Path, cancellationToken: Token));
            Assert.Equal(VaultError.InvalidFormat, error.Error);
        }
    }

    [Fact]
    public async Task ActualSqliteFullErrorRollsBackAndPreservesExistingCredential()
    {
        await using var f = await VaultFixture.Create(new SqliteVaultOptions { MaximumPagesForTesting = 8 });
        var rp = new RpFixture();
        var initial = await f.Client().RegisterAsync(rp.Creation().ToJson(), Token);
        var client = new PasskeyClient(f.Vault, new FixedClientContextProvider("https://login.example.com"), new TestConsent());
        var hitLimit = false;
        for (var i = 0; i < 20; i++)
        {
            var count = (await f.Vault.FindAsync("example.com", Token)).Count;
            var options = JsonNode.Parse(rp.Creation().ToJson())!;
            options["user"]!["id"] = System.Buffers.Text.Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(32));
            options["user"]!["name"] = new string('n', 1000);
            options["user"]!["displayName"] = new string('d', 1000);
            options["authenticatorSelection"]!["userVerification"] = "discouraged";
            try { await client.RegisterAsync(options.ToJsonString(), Token); }
            catch (SqliteException error) when (error.SqliteErrorCode == 13)
            {
                hitLimit = true;
                Assert.Equal(count, (await f.Vault.FindAsync("example.com", Token)).Count);
                break;
            }
        }
        Assert.True(hitLimit, "The test must actually exercise SQLITE_FULL.");
        var request = rp.Request(System.Buffers.Text.Base64Url.DecodeFromChars(initial.Id));
        Assert.Equal(initial.Id, (await f.Client().AuthenticateAsync(request.ToJson(), Token)).Id);
    }

    [Fact]
    public async Task FailedPasswordChangeKeepsOldWrappingKeyUsable()
    {
        await using var f = await VaultFixture.Create();
        var next = "another-test-only-password".ToCharArray();
        f.Vault.WriteObserver = phase => { if (phase == VaultWritePhase.BeforeCommit) throw new IOException("Injected password transaction failure."); };
        await Assert.ThrowsAsync<IOException>(() => f.Vault.ChangePasswordAsync(f.Password, next, Token));
        f.Vault.WriteObserver = null;
        await f.Reopen();
        await f.Vault.UnlockAsync(f.Password, Token);
        Assert.True(f.Vault.IsUnlocked);
        Assert.False(await f.Vault.VerifyPasswordAsync(next, Token));
        Array.Clear(next);
    }


    [Fact]
    public async Task CancellationAtPrecommitCheckpointDoesNotReplaceExistingCredential()
    {
        await using var f = await VaultFixture.Create();
        var rp = new RpFixture();
        var initial = await f.Client().RegisterAsync(rp.Creation().ToJson(), Token);
        using var cancelled = CancellationTokenSource.CreateLinkedTokenSource(Token);
        f.Vault.WriteObserver = phase => { if (phase == VaultWritePhase.BeforeCommit) cancelled.Cancel(); };
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => f.Client().RegisterAsync(rp.Creation().ToJson(), cancelled.Token));
        f.Vault.WriteObserver = null;
        Assert.Equal(initial.Id, Assert.Single(await f.Vault.FindAsync("example.com", Token)).Id);
    }

    [Fact]
    public async Task ChangingPasswordDoesNotSilentlyLowerTheExistingKdfCost()
    {
        await using var f = await VaultFixture.Create(new SqliteVaultOptions { Kdf = new VaultKdfParameters { Iterations = 4 } });
        await f.Reopen(); // Default host policy is three iterations; the existing file is stronger.
        await f.Vault.UnlockAsync(f.Password, Token);
        var next = "new-secret-for-cost-preservation".ToCharArray();
        try
        {
            await f.Vault.ChangePasswordAsync(f.Password, next, Token);
            using var connection = Connect(f.Path);
            Assert.Equal(4, VaultDatabase.ReadHeader(connection).Kdf.Iterations);
        }
        finally { Array.Clear(next); }
    }

    [Fact]
    public void Argon2idMatchesRfc9106Section53Vector()
    {
        var builder = new Argon2Parameters.Builder(Argon2Parameters.Argon2id).WithVersion(Argon2Parameters.Version13)
            .WithParallelism(4).WithMemoryAsKB(32).WithIterations(3)
            .WithSalt(Enumerable.Repeat((byte)2, 16).ToArray()).WithSecret(Enumerable.Repeat((byte)3, 8).ToArray())
            .WithAdditional(Enumerable.Repeat((byte)4, 12).ToArray());
        var parameters = builder.Build();
        var generator = new Argon2BytesGenerator();
        generator.Init(parameters);
        var password = Enumerable.Repeat((byte)1, 32).ToArray();
        var output = new byte[32];
        try
        {
            generator.GenerateBytes(password, output);
            Assert.Equal("0D640DF58D78766C08C037A34A8B53C9D01EF0452D75B65EB52520E96B01E659", Convert.ToHexString(output));
        }
        finally { CryptographicOperations.ZeroMemory(password); CryptographicOperations.ZeroMemory(output); parameters.Clear(); builder.Clear(); }
    }
}
