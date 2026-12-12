using FirewallReview.Core;
if (args.Length == 0 || args[0] is "--help" or "-h") { Console.WriteLine("Usage: FirewallReview.Cli <policy.csv|policy.xlsx|panos.txt|forti.conf> [report.xlsx|report.pdf|report.docx|report.md|report.json|report.csv] [site]"); return args.Length == 0 ? 2 : 0; }
try
{
    var input = await PolicyReader.ReadAsync(args[0]);
    foreach (var warning in input.ImportWarnings)
        Console.Error.WriteLine("Import note: " + warning);
    var report = ReviewEngine.Analyze(input, args.Length > 2 ? args[2] : "Firewall review");
    if (args.Length < 2)
        Console.WriteLine(WorkbookExport.Json(report));
    else
    {
        var ext = Path.GetExtension(args[1]).ToLowerInvariant();
        if (ext == ".xlsx")
            WorkbookExport.Write(report, args[1]);
        else if (ext == ".pdf")
            ReportDocumentExporter.WritePdf(report, args[1]);
        else if (ext == ".docx")
            ReportDocumentExporter.WriteWord(report, args[1]);
        else if (ext == ".md")
            await AtomicFile.WriteAsync(args[1], ReportDocumentExporter.Markdown(report));
        else if (ext == ".csv")
            await ReportDocumentExporter.WriteCsvAsync(report.Rules, args[1]);
        else
            await AtomicFile.WriteAsync(args[1], WorkbookExport.Json(report));
    }
    return 0;
}
catch (Exception ex)
{
    Console.Error.WriteLine(ex.Message);
    return 1;
}
