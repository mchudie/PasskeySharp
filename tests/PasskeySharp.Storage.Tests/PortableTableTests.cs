using DocumentFormat.OpenXml.Packaging;
using DocumentFormat.OpenXml.Spreadsheet;
using DocumentFormat.OpenXml.Validation;
using PasskeySharp.Core;
using PasskeySharp.PortabilityExample;

namespace PasskeySharp.Storage.Tests;

public sealed class PortableTableTests
{
    private static CancellationToken Token => TestContext.Current.CancellationToken;

    [Fact]
    public async Task LongMetadataAndRsa4096SurviveCsvXlsxSharedStringsAndBusinessDatabase()
    {
        await using var f = await VaultFixture.Create(); var values = new List<string>();
        foreach (var (alg, largeRsa) in new[] { (-7, false), (-257, false), (-257, true), (-8, false) })
        {
            using var source = await SyntheticCredentials.CreateAsync(alg, largeRsa, longMetadata: true, token: Token);
            values.Add(PasskeyData.SerializeUnencrypted(source));
        }
        var csv = Path.Combine(f.DirectoryPath, "long.csv"); var xlsx = Path.Combine(f.DirectoryPath, "long.xlsx");
        CredentialTables.WriteCsv(csv, values); CredentialTables.WriteXlsx(xlsx, values);
        Assert.Equal(values, CredentialTables.ReadCsv(csv)); Assert.Equal(values, CredentialTables.ReadXlsx(xlsx));
        using (var doc = SpreadsheetDocument.Open(xlsx, true))
        {
            Assert.Empty(new OpenXmlValidator().Validate(doc, Token));
            var wb = doc.WorkbookPart!; var shared = wb.AddNewPart<SharedStringTablePart>(); shared.SharedStringTable = new SharedStringTable();
            var n = 0;
            foreach (var cell in wb.WorksheetParts.Single().Worksheet!.Descendants<Cell>())
            {
                shared.SharedStringTable.Append(new SharedStringItem(new Text(cell.InlineString!.InnerText)));
                cell.InlineString = null; cell.DataType = CellValues.SharedString; cell.CellValue = new CellValue((n++).ToString());
            }
            shared.SharedStringTable.Save(); wb.WorksheetParts.Single().Worksheet!.Save();
        }
        // This emulates a valid library rewrite, not an assertion that native Excel was run.
        Assert.Equal(values, CredentialTables.ReadXlsx(xlsx));
        var db = new BusinessCredentialStore(Path.Combine(f.DirectoryPath, "business.db"));
        Assert.Equal((4, 0), db.Import(CredentialTables.ReadXlsx(xlsx), Token));
        Assert.Equal((0, 4), db.Import(values, Token)); Assert.Equal(values, db.Export(Token));
        using (var doc = SpreadsheetDocument.Open(xlsx, true))
        {
            doc.WorkbookPart!.WorksheetParts.Single().Worksheet!.Descendants<Cell>().Skip(1).First().CellFormula = new CellFormula("1+1");
        }
        Assert.Throws<InvalidDataException>(() => CredentialTables.ReadXlsx(xlsx));
    }

    [Fact]
    public async Task BusinessBatchImportIsAtomicAndRegistrationWaitsForPersistence()
    {
        await using var f = await VaultFixture.Create(); var path = Path.Combine(f.DirectoryPath, "business.db");
        var db = new BusinessCredentialStore(path);
        using var existing = await SyntheticCredentials.CreateAsync(-7, token: Token);
        var current = PasskeyData.SerializeUnencrypted(existing); db.Import([current], Token);
        using var incoming = await SyntheticCredentials.CreateAsync(-8, token: Token);
        var changed = PasskeyData.SerializeUnencryptedBytes(existing);
        changed[4] ^= 1; // A different valid 32-byte ID with the same discoverable RP/user is an import conflict.
        Assert.Throws<InvalidDataException>(() => db.Import([PasskeyData.SerializeUnencrypted(incoming), "psku:" + System.Buffers.Text.Base64Url.EncodeToString(changed)], Token));
        Assert.Equal(new[] { current }, db.Export(Token));
        var failing = new BusinessCredentialStore(path, _ => throw new IOException("Synthetic persistence failure."), PasskeyData.DeserializeUnencrypted);
        await Assert.ThrowsAsync<IOException>(() => new SoftwareAuthenticator(failing, SyntheticCredentials.Interaction).MakeCredentialAsync(
            new MakeCredentialRequest("other.example", "Other", new PasskeyUser([2], "n", "d"), new byte[32], "https://other.example", [-7]), Token));
        Assert.Equal(new[] { current }, db.Export(Token));
        System.Security.Cryptography.CryptographicOperations.ZeroMemory(changed);
    }
}
