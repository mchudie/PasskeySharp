using DocumentFormat.OpenXml;
using DocumentFormat.OpenXml.Packaging;
using DocumentFormat.OpenXml.Spreadsheet;
using Microsoft.VisualBasic.FileIO;
using PasskeySharp.Core;

namespace PasskeySharp.PortabilityExample;

// One TEXT column, no formulas. Supports inline/shared strings so a native Excel save can be tested separately.
public static class CredentialTables
{
    private const string Header = "PasskeyData";
    private const int MaximumRows = 4096;
    private const long MaximumFileBytes = 64 * 1024 * 1024;

    public static void WriteCsv(string path, IEnumerable<string> values)
    {
        var rows = Bound(values);
        using var stream = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None);
        using var writer = new StreamWriter(stream, new System.Text.UTF8Encoding(false));
        writer.WriteLine(Header);
        foreach (var value in rows) writer.WriteLine('"' + value.Replace("\"", "\"\"", StringComparison.Ordinal) + '"');
    }
    public static IReadOnlyList<string> ReadCsv(string path)
    {
        CheckFile(path);
        using var parser = new TextFieldParser(path, System.Text.Encoding.UTF8, detectEncoding: true)
            { TextFieldType = FieldType.Delimited, HasFieldsEnclosedInQuotes = true, TrimWhiteSpace = false };
        parser.SetDelimiters(",");
        if (parser.ReadFields() is not [Header]) throw new InvalidDataException("Expected one PasskeyData column.");
        var rows = new List<string>();
        while (!parser.EndOfData)
        {
            if (parser.ReadFields() is not [var value]) throw new InvalidDataException("Expected one column per row.");
            Add(rows, value);
        }
        return rows;
    }
    public static void WriteXlsx(string path, IEnumerable<string> values)
    {
        var rows = Bound(values);
        using var stream = new FileStream(path, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None);
        using var doc = SpreadsheetDocument.Create(stream, SpreadsheetDocumentType.Workbook);
        var wb = doc.AddWorkbookPart(); wb.Workbook = new Workbook();
        var sheet = wb.AddNewPart<WorksheetPart>(); var data = new SheetData(); sheet.Worksheet = new Worksheet(data);
        uint index = 1;
        foreach (var value in new[] { Header }.Concat(rows))
        {
            var row = new Row { RowIndex = index };
            row.Append(new Cell { CellReference = "A" + index++, DataType = CellValues.InlineString,
                InlineString = new InlineString(new Text(value) { Space = SpaceProcessingModeValues.Preserve }) });
            data.Append(row);
        }
        wb.Workbook.Append(new Sheets(new Sheet { Name = "Passkeys", SheetId = 1, Id = wb.GetIdOfPart(sheet) }));
        sheet.Worksheet.Save(); wb.Workbook.Save();
    }
    public static IReadOnlyList<string> ReadXlsx(string path)
    {
        CheckFile(path);
        using (var zip = System.IO.Compression.ZipFile.OpenRead(path))
        {
            if (zip.Entries.Count > 256 || zip.Entries.Sum(e => e.Length) > MaximumFileBytes)
                throw new InvalidDataException("XLSX expanded size or part count exceeds the example's limits.");
        }
        using var doc = SpreadsheetDocument.Open(path, false, new OpenSettings { MaxCharactersInPart = 16 * 1024 * 1024 });
        var wb = doc.WorkbookPart ?? throw new InvalidDataException("Missing workbook.");
        if (wb.VbaProjectPart is not null) throw new InvalidDataException("Macro workbooks are not supported by this example.");
        var sheet = wb.Workbook?.Sheets?.Elements<Sheet>().SingleOrDefault(s => s.Name == "Passkeys")
            ?? throw new InvalidDataException("Missing Passkeys worksheet.");
        var part = (WorksheetPart)wb.GetPartById(sheet.Id!);
        var data = part.Worksheet?.GetFirstChild<SheetData>() ?? throw new InvalidDataException("Missing rows.");
        var result = new List<string>(); var first = true;
        foreach (var row in data.Elements<Row>())
        {
            var cells = row.Elements<Cell>().Where(c => c.CellValue is not null || c.InlineString is not null || c.CellFormula is not null).ToArray();
            if (cells.Length == 0) continue;
            if (cells.Length != 1 || cells[0].CellReference?.Value is not { } address || address != "A" + row.RowIndex?.Value)
                throw new InvalidDataException("Expected one text column.");
            var cell = cells[0]; if (cell.CellFormula is not null) throw new InvalidDataException("Formulas are not credentials.");
            string text;
            if (cell.DataType?.Value == CellValues.InlineString) text = cell.InlineString?.InnerText ?? "";
            else if (cell.DataType?.Value == CellValues.SharedString)
            {
                if (!int.TryParse(cell.CellValue?.Text, out var id) || id < 0) throw new InvalidDataException("Invalid shared string.");
                text = wb.SharedStringTablePart?.SharedStringTable?.Elements<SharedStringItem>().ElementAtOrDefault(id)?.InnerText
                    ?? throw new InvalidDataException("Missing shared string.");
            }
            else if (cell.DataType?.Value == CellValues.String) text = cell.CellValue?.Text ?? "";
            else throw new InvalidDataException("Credential cells must be text.");
            if (first) { if (text != Header) throw new InvalidDataException("Missing PasskeyData header."); first = false; }
            else Add(result, text);
        }
        if (first) throw new InvalidDataException("Missing header.");
        return result;
    }
    private static List<string> Bound(IEnumerable<string> values) { var rows = new List<string>(); foreach (var value in values) Add(rows, value); return rows; }
    private static void Add(List<string> rows, string value)
    {
        if (rows.Count >= MaximumRows || value.Length > PasskeyData.MaximumTextLength) throw new InvalidDataException("Table limit exceeded.");
        _ = PasskeyData.GetProtection(value); // Prevent arbitrary formula-like strings; full validation belongs to import.
        rows.Add(value);
    }
    private static void CheckFile(string path) { if (new FileInfo(path).Length > MaximumFileBytes) throw new InvalidDataException("Table file too large."); }
}
