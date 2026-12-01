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
    private const string Version = "0.1.0-preview.1";
    private const string Repository = "https://github.com/mchudie/PasskeySharp";
    private const string PslHash = "457C31334137A1EB0759A4B81C87D0EECD4E1F6D3EE25A05B7C2837CBC2AA7F2";
    private static readonly Guid SourceLinkKind = new("CC110556-A091-4D38-9FEC-25AB9A351A6A");
    private static readonly Guid EmbeddedSourceKind = new("0E8A571B-6926-466E-B4AD-8AB04611F5FE");

    internal static int Verify(string package, string symbols, string commit, string repositoryRoot, string consumerRoot)
    {
        using var zip = ZipFile.OpenRead(package);
        using var symbolZip = ZipFile.OpenRead(symbols);
        using var nuspecStream = new MemoryStream(Read(zip, "PasskeySharp.nuspec"));
        var nuspec = XDocument.Load(nuspecStream);
        var metadata = nuspec.Root!.Elements().Single(e => e.Name.LocalName == "metadata");
        string Value(string name) => metadata.Elements().Single(e => e.Name.LocalName == name).Value;
        Check(Value("id") == "PasskeySharp" && Value("version") == Version, "Package identity/version");
        Check(Value("license") == "MIT AND MPL-2.0", "Code and data license expression");
        Check(Value("authors").Length > 0 && Value("description").Contains("Not production-ready", StringComparison.OrdinalIgnoreCase), "Preview metadata");
        var repo = metadata.Elements().Single(e => e.Name.LocalName == "repository");
        Check((string?)repo.Attribute("url") == Repository && (string?)repo.Attribute("commit") == commit, "Repository URL/commit");
        var dependencies = metadata.Descendants().Where(e => e.Name.LocalName == "dependency")
            .Select(e => (string)e.Attribute("id")!).Order().ToArray();
        Check(dependencies.SequenceEqual(new[] { "Nager.PublicSuffix", "System.Formats.Cbor" }), "Only two runtime dependencies");
        Check(zip.Entries.Where(e => e.FullName.StartsWith("lib/") && e.FullName.EndsWith(".dll"))
            .Select(e => e.FullName).SequenceEqual(new[] { "lib/net10.0/PasskeySharp.dll" }), "One implementation assembly");
        var readme = Encoding.UTF8.GetString(Read(zip, Value("readme")));
        Check(readme.Contains("Early preview") && readme.Contains("not production-ready"), "Early-preview README");
        Check(Encoding.UTF8.GetString(Read(zip, "LICENSE")).StartsWith("MIT License"), "MIT text");
        Check(Encoding.UTF8.GetString(Read(zip, "third-party/publicsuffix/LICENSE")).Contains("Mozilla Public License Version 2.0"), "MPL text");
        Check(Encoding.UTF8.GetString(Read(zip, "THIRD-PARTY-NOTICES.md")).Contains("Public Suffix List"), "Third-party notices");
        Check(Convert.ToHexString(SHA256.HashData(Read(zip, "third-party/publicsuffix/public_suffix_list.dat"))) == PslHash, "Unmodified PSL source is supplied");
        using var documentationStream = new MemoryStream(Read(zip, "lib/net10.0/PasskeySharp.xml"));
        var docs = XDocument.Load(documentationStream);
        Check(docs.Descendants("member").Any(e => ((string?)e.Attribute("name"))?.StartsWith("M:PasskeySharp.WebAuthn.PasskeyClient.RegisterAsync") == true), "Public API XML documentation");

        var dll = Read(zip, "lib/net10.0/PasskeySharp.dll");
        Check(SHA256.HashData(dll).SequenceEqual(SHA256.HashData(File.ReadAllBytes(typeof(PasskeyClient).Assembly.Location))), "Consumer loaded the packaged SDK bytes");
        Check(typeof(PasskeyClient).Assembly == typeof(SoftwareAuthenticator).Assembly, "Core and WebAuthn share the implementation assembly");
        Check(typeof(PasskeyClient).Assembly.GetName().Name == "PasskeySharp", "Assembly name");
        Check(typeof(PasskeyClient).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()!.InformationalVersion == Version + "+" + commit, "Informational version includes source commit");
        Check(!typeof(PasskeyClient).Assembly.GetTypes().Any(t => t.Name.Contains("Simulated") || t.Name.Contains("AlwaysApprove")), "No test approval implementation in the package");

        using var assets = JsonDocument.Parse(File.ReadAllText(Path.Combine(consumerRoot, "obj", "project.assets.json")));
        Check(assets.RootElement.GetProperty("libraries").GetProperty("PasskeySharp/" + Version).GetProperty("type").GetString() == "package", "Actual PackageReference, not ProjectReference");
        var cachedPackage = Path.Combine(consumerRoot, ".packages", "passkeysharp", Version, "passkeysharp." + Version + ".nupkg");
        Check(SHA256.HashData(File.ReadAllBytes(cachedPackage)).SequenceEqual(SHA256.HashData(File.ReadAllBytes(package))), "Fresh isolated cache contains the generated nupkg");

        var pdb = Read(zip, "lib/net10.0/PasskeySharp.pdb");
        Check(pdb.SequenceEqual(Read(symbolZip, "lib/net10.0/PasskeySharp.pdb")), "Main/symbol package PDBs match");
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
            Check(relative.StartsWith("src/PasskeySharp/") && relative.EndsWith(".cs"), "Only product C# sources in symbols");
            Check(source.SequenceEqual(ReadGitBlob(repositoryRoot, commit, relative)), "SourceLink document matches the committed Git blob");
            productSources++;
        }
        Check(productSources >= 14, "Every product source is embedded and mapped");
        return productSources;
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
