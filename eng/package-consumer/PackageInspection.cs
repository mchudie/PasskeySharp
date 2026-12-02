using System.Buffers.Binary;
using System.Diagnostics;
using System.IO.Compression;
using System.Reflection;
using System.Reflection.Metadata;
using System.Reflection.PortableExecutable;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Xml.Linq;
using PasskeySharp.Core;
using PasskeySharp.WebAuthn;

internal static class PackageInspection
{
    private const string Repository = "https://github.com/mchudie/PasskeySharp";
    private const string PslHash = "457C31334137A1EB0759A4B81C87D0EECD4E1F6D3EE25A05B7C2837CBC2AA7F2";
    private static readonly Guid SourceLinkKind = new("CC110556-A091-4D38-9FEC-25AB9A351A6A");
    private static readonly Guid EmbeddedSourceKind = new("0E8A571B-6926-466E-B4AD-8AB04611F5FE");

    internal static int Verify(string package, string symbols, string commit, string repositoryRoot, string consumerRoot, string version, Assembly? loadedAssembly = null)
    {
        loadedAssembly ??= typeof(PasskeyClient).Assembly;
        var id = loadedAssembly.GetName().Name!;
        var isSqlite = id == "PasskeySharp.Storage.Sqlite";
        var libraryPath = "lib/net10.0/" + id;
        using var zip = ZipFile.OpenRead(package);
        using var symbolZip = ZipFile.OpenRead(symbols);
        CheckEntries(zip, id, symbolsOnly: false, isSqlite);
        CheckEntries(symbolZip, id, symbolsOnly: true, isSqlite);
        using var nuspecStream = new MemoryStream(Read(zip, id + ".nuspec"));
        var nuspec = XDocument.Load(nuspecStream);
        var metadata = nuspec.Root!.Elements().Single(e => e.Name.LocalName == "metadata");
        string Value(string name) => metadata.Elements().Single(e => e.Name.LocalName == name).Value;
        Check(Value("id") == id && Value("version") == version, "Package identity/version");
        Check(Value("license") == (isSqlite ? "MIT" : "MIT AND MPL-2.0"), "Code and data license expression");
        Check(Value("authors").Length > 0 && Value("description").Contains("Not production-ready", StringComparison.OrdinalIgnoreCase), "Preview metadata");
        var repo = metadata.Elements().Single(e => e.Name.LocalName == "repository");
        Check((string?)repo.Attribute("url") == Repository && (string?)repo.Attribute("commit") == commit, "Repository URL/commit");
        var dependencies = metadata.Descendants().Where(e => e.Name.LocalName == "dependency")
            .Select(e => (string)e.Attribute("id")!).Order().ToArray();
        Check(dependencies.SequenceEqual(isSqlite ? new[] { "BouncyCastle.Cryptography", "Microsoft.Data.Sqlite", "PasskeySharp", "SQLite", "SQLitePCLRaw.bundle_e_sqlite3" }
            : new[] { "BouncyCastle.Cryptography", "Nager.PublicSuffix", "System.Formats.Cbor" }), "Expected runtime dependency boundary");
        Check(zip.Entries.Where(e => e.FullName.StartsWith("lib/") && e.FullName.EndsWith(".dll"))
            .Select(e => e.FullName).SequenceEqual(new[] { libraryPath + ".dll" }), "One implementation assembly per package");
        var readme = Encoding.UTF8.GetString(Read(zip, Value("readme")));
        Check(readme.Contains("Early preview") && readme.Contains("not production-ready"), "Early-preview README");
        Check(readme.Contains(isSqlite ? "ExportCredentialUnencryptedAsync" : "SerializeUnencrypted"), "README describes portable APIs");
        Check(Encoding.UTF8.GetString(Read(zip, "LICENSE")).StartsWith("MIT License"), "MIT text");
        Check(Encoding.UTF8.GetString(Read(zip, "THIRD-PARTY-NOTICES.md")).Contains("Public Suffix List"), "Third-party notices");
        if (!isSqlite)
        {
            Check(Encoding.UTF8.GetString(Read(zip, "third-party/publicsuffix/LICENSE")).Contains("Mozilla Public License Version 2.0"), "MPL text");
            Check(Convert.ToHexString(SHA256.HashData(Read(zip, "third-party/publicsuffix/public_suffix_list.dat"))) == PslHash, "Unmodified PSL source is supplied");
        }
        using var documentationStream = new MemoryStream(Read(zip, libraryPath + ".xml"));
        var docs = XDocument.Load(documentationStream);
        Check(docs.Descendants("member").Any(e => ((string?)e.Attribute("name"))?.StartsWith(isSqlite
            ? "M:PasskeySharp.Storage.Sqlite.SqliteCredentialStore.CreateAsync" : "M:PasskeySharp.WebAuthn.PasskeyClient.RegisterAsync") == true), "Public API XML documentation");
        foreach (var method in isSqlite
            ? new[] { "ExportCredentialUnencryptedAsync", "ExportCredentialWithPasswordAsync", "ExportCredentialWithKeyAsync", "ImportCredentialAsync", "SetCredentialBackupStateAsync" }
            : new[] { "SerializeUnencrypted", "DeserializeUnencrypted", "SerializeUnencryptedBytes", "DeserializeUnencryptedBytes", "SerializeWithPassword", "DeserializeWithPassword", "SerializeWithKey", "DeserializeWithKey" })
            Check(docs.Descendants("member").Any(e => ((string?)e.Attribute("name"))?.Contains("." + method + "(", StringComparison.Ordinal) == true), "Portable XML docs: " + method);

        var dll = Read(zip, libraryPath + ".dll");
        Check(SHA256.HashData(dll).SequenceEqual(SHA256.HashData(File.ReadAllBytes(loadedAssembly.Location))), "Consumer loaded the packaged assembly bytes");
        Check(typeof(PasskeyClient).Assembly == typeof(SoftwareAuthenticator).Assembly, "Core and WebAuthn share the implementation assembly");
        Check(typeof(PasskeyClient).Assembly.GetName().Name == "PasskeySharp", "Assembly name");
        Check(loadedAssembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()!.InformationalVersion == version + "+" + commit, "Informational version includes source commit");
        Check(!loadedAssembly.GetTypes().Any(t => t.Name.Contains("Simulated") || t.Name.Contains("AlwaysApprove")), "No test approval implementation in the package");

        using var assets = JsonDocument.Parse(File.ReadAllText(Path.Combine(consumerRoot, "obj", "project.assets.json")));
        Check(assets.RootElement.GetProperty("libraries").GetProperty(id + "/" + version).GetProperty("type").GetString() == "package", "Actual PackageReference, not ProjectReference");
        Check(assets.RootElement.GetProperty("libraries").GetProperty("PasskeySharp/" + version).GetProperty("type").GetString() == "package", "Matching main package resolved");
        if (!isSqlite) Check(!assets.RootElement.GetProperty("libraries").EnumerateObject().Any(p => p.Name.Contains("Sqlite", StringComparison.OrdinalIgnoreCase)), "Main consumer has no SQLite dependency");
        var lowerId = id.ToLowerInvariant();
        var cachedPackage = Path.Combine(consumerRoot, ".packages", lowerId, version, lowerId + "." + version + ".nupkg");
        Check(SHA256.HashData(File.ReadAllBytes(cachedPackage)).SequenceEqual(SHA256.HashData(File.ReadAllBytes(package))), "Fresh isolated cache contains the generated nupkg");

        var pdb = Read(zip, libraryPath + ".pdb");
        Check(pdb.SequenceEqual(Read(symbolZip, libraryPath + ".pdb")), "Main/symbol package PDBs match");
        using var provider = MetadataReaderProvider.FromPortablePdbStream(new MemoryStream(pdb));
        var reader = provider.GetMetadataReader();
        using var pe = new PEReader(new MemoryStream(dll));
        var codeViewEntry = pe.ReadDebugDirectory().Single(e => e.Type == DebugDirectoryEntryType.CodeView);
        var codeView = pe.ReadCodeViewDebugDirectoryData(codeViewEntry);
        var pdbId = reader.DebugMetadataHeader!.Id.ToArray();
        Check(codeView.Guid == new Guid(pdbId.AsSpan(0, 16)) && codeViewEntry.Stamp == BinaryPrimitives.ReadUInt32LittleEndian(pdbId.AsSpan(16)), "PDB identity matches assembly");

        var sourceLink = reader.CustomDebugInformation.Select(reader.GetCustomDebugInformation)
            .Single(c => reader.GetGuid(c.Kind) == SourceLinkKind);
        using var mapping = JsonDocument.Parse(reader.GetBlobBytes(sourceLink.Value));
        var mappings = mapping.RootElement.GetProperty("documents").EnumerateObject()
            .OrderByDescending(p => p.Name.Length).ToArray();
        var expectedUrl = "https://raw.githubusercontent.com/mchudie/PasskeySharp/" + commit + "/";
        Check(mappings.Length > 0 && mappings.All(m => m.Value.GetString()!.StartsWith(expectedUrl)), "SourceLink URL pins the commit");
        var productSources = 0;
        foreach (var documentHandle in reader.Documents)
        {
            var document = reader.GetDocument(documentHandle);
            var name = reader.GetString(document.Name).Replace('\\', '/');
            var embedded = reader.GetCustomDebugInformation(documentHandle).Select(reader.GetCustomDebugInformation)
                .Single(c => reader.GetGuid(c.Kind) == EmbeddedSourceKind);
            var payload = reader.GetBlobBytes(embedded.Value);
            var originalLength = BinaryPrimitives.ReadInt32LittleEndian(payload);
            byte[] source;
            if (originalLength == 0) source = payload[4..];
            else
            {
                Check(originalLength > 0 && originalLength < 1_000_000, "Bounded embedded source length");
                using var deflate = new DeflateStream(new MemoryStream(payload, 4, payload.Length - 4), CompressionMode.Decompress);
                using var target = new MemoryStream();
                deflate.CopyTo(target);
                source = target.ToArray();
                Check(source.Length == originalLength, "Embedded source decompression");
            }
            Check(SHA256.HashData(source).SequenceEqual(reader.GetBlobBytes(document.Hash)), "Embedded source matches PDB checksum");
            if (name.Contains("/obj/")) continue;
            var match = mappings.First(m => m.Name.EndsWith('*') && name.StartsWith(m.Name[..^1], StringComparison.Ordinal));
            var relative = name[match.Name[..^1].Length..];
            Check(relative.StartsWith("src/" + id + "/") && relative.EndsWith(".cs"), "Only product C# sources in symbols");
            Check(source.SequenceEqual(ReadGitBlob(repositoryRoot, commit, relative)), "SourceLink document matches the committed Git blob");
            productSources++;
        }
        Check(productSources >= (isSqlite ? 8 : 14), "Every product source is embedded and mapped");
        return productSources;
    }

    private static void CheckEntries(ZipArchive archive, string id, bool symbolsOnly, bool isSqlite)
    {
        var allowed = new HashSet<string>(StringComparer.Ordinal)
        { "_rels/.rels", "[Content_Types].xml", id + ".nuspec", $"lib/net10.0/{id}.pdb", ".signature.p7s" };
        if (!symbolsOnly)
        {
            allowed.UnionWith(["LICENSE", "README.md", "THIRD-PARTY-NOTICES.md", $"lib/net10.0/{id}.dll", $"lib/net10.0/{id}.xml"]);
            if (!isSqlite) allowed.UnionWith(["third-party/publicsuffix/LICENSE", "third-party/publicsuffix/public_suffix_list.dat"]);
        }
        Check(archive.Entries.Select(e => e.FullName).Distinct(StringComparer.Ordinal).Count() == archive.Entries.Count, "No duplicate package entries");
        foreach (var entry in archive.Entries)
        {
            var metadata = entry.FullName.StartsWith("package/services/metadata/core-properties/", StringComparison.Ordinal)
                && entry.FullName.EndsWith(".psmdcp", StringComparison.Ordinal) && !entry.FullName.Contains("..");
            Check(allowed.Contains(entry.FullName) || metadata, "Only runtime, license and symbol files are shipped: " + entry.FullName);
        }
    }

    private static byte[] Read(ZipArchive archive, string path)
    {
        using var stream = (archive.GetEntry(path) ?? throw new InvalidOperationException("Missing package entry: " + path)).Open();
        using var memory = new MemoryStream();
        stream.CopyTo(memory);
        return memory.ToArray();
    }

    private static byte[] ReadGitBlob(string repositoryRoot, string commit, string path)
    {
        var start = new ProcessStartInfo("git") { WorkingDirectory = repositoryRoot, RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false };
        start.ArgumentList.Add("show");
        start.ArgumentList.Add(commit + ":" + path);
        using var process = Process.Start(start)!;
        using var bytes = new MemoryStream();
        process.StandardOutput.BaseStream.CopyTo(bytes);
        var error = process.StandardError.ReadToEnd();
        process.WaitForExit();
        Check(process.ExitCode == 0, "Read committed source: " + error);
        return bytes.ToArray();
    }

    internal static void Check(bool condition, string description)
    {
        if (!condition) throw new InvalidOperationException("Package validation failed: " + description);
    }
}
