using FirewallReview.Core;
namespace FirewallReview.Tests;

/// <summary>Imports that keep going on imperfect files and explain what they skipped or refused.</summary>
public class ImportTests
{
    private static string Fixture(string name) => Path.Combine(AppContext.BaseDirectory, "Fixtures", name);

    private static async Task<T> WithFile<T>(string extension, string content, Func<string, Task<T>> body)
    {
        var path = Path.Combine(Path.GetTempPath(), Guid.NewGuid() + extension);
        await File.WriteAllTextAsync(path, content);
        try { return await body(path); }
        finally { File.Delete(path); }
    }

    private static Task<PolicyInput> Read(string extension, string content, FirewallVendor vendor = FirewallVendor.Auto) =>
        WithFile(extension, content, path => PolicyReader.ReadAsync(path, vendor));

    private static Task<InvalidDataException> Rejects(string extension, string content, FirewallVendor vendor = FirewallVendor.Auto) =>
        WithFile(extension, content, path => Assert.ThrowsAsync<InvalidDataException>(() => PolicyReader.ReadAsync(path, vendor)));

    private static async Task<string[]> PaloLines() => (await File.ReadAllLinesAsync(Fixture("palo.csv"))).Where(l => l.Length > 0).ToArray();

    [Fact]
    public async Task Rows_with_the_wrong_field_count_are_skipped_and_reported()
    {
        var lines = (await PaloLines()).ToList();
        lines.Insert(3, "broken,row,with,too,few,fields");
        var input = await Read(".csv", string.Join("\n", lines));

        Assert.Equal(lines.Count - 2, input.Rules.Count);
        Assert.Equal(Enumerable.Range(1, input.Rules.Count), input.Rules.Select(r => r.Position));
        var warning = Assert.Single(input.ImportWarnings);
        Assert.Contains("Skipped 1 row", warning);
        Assert.Contains("line 4 (6 fields", warning);

        var report = ReviewEngine.Analyze(input, "Skipped");
        Assert.Contains(report.CoverageNotes, n => n.Contains("Skipped 1 row"));
    }

    [Fact]
    public async Task A_file_where_no_row_can_be_read_is_rejected_with_the_reasons()
    {
        var header = (await PaloLines())[0];
        var ex = await Rejects(".csv", header + "\nonly,three,fields\nand,two");
        Assert.Contains("None of the policy rows could be read", ex.Message);
        Assert.Contains("line 2", ex.Message);
    }

    [Fact]
    public async Task Missing_optional_columns_become_unknown_evidence_instead_of_an_error()
    {
        var lines = await PaloLines();
        var headers = lines[0].Split(',');
        int tags = Array.IndexOf(headers, "Tags"), hits = Array.IndexOf(headers, "Rule Usage Hit Count");
        string Drop(string line) => string.Join(",", line.Split(',').Where((_, i) => i != tags && i != hits));
        var input = await Read(".csv", string.Join("\n", lines.Select(Drop)));

        Assert.Equal(lines.Length - 1, input.Rules.Count);
        Assert.Contains(input.ImportWarnings, w => w.Contains("Columns not in this export: Tags, Rule Usage Hit Count"));
        Assert.All(input.Rules, r => Assert.Equal("unknown", r.Get("Tags")));

        var report = ReviewEngine.Analyze(input, "Partial");
        Assert.Empty(report.Tables["Tags None"]);
        Assert.Empty(report.Tables["Zero Hit Rules"]);
        Assert.Equal("Needs evidence", report.Alerts.Single(a => a.Id == "ALT-EVD-001").Status);
    }

    [Fact]
    public async Task Core_columns_are_still_required()
    {
        var ex = await Rejects(".csv", "Name,Source Zone,Rule Usage Hit Count\nr1,trust,0");
        Assert.Contains("Missing required columns: Source Address, Destination Address, Service, Action", ex.Message);
    }

    [Fact]
    public async Task Semicolon_and_tab_delimited_exports_are_read()
    {
        var lines = await PaloLines();
        var semicolon = await Read(".csv", string.Join("\n", lines.Select(l => l.Replace(',', ';'))));
        var tab = await Read(".csv", string.Join("\n", lines.Select(l => l.Replace(',', '\t'))));
        Assert.Equal(lines.Length - 1, semicolon.Rules.Count);
        Assert.Equal(lines.Length - 1, tab.Rules.Count);
        Assert.Equal("tcp-443", semicolon.Rules[0].Get("Service"));
        Assert.Empty(semicolon.ImportWarnings);
    }

    [Fact]
    public async Task Trailing_empty_columns_and_blank_lines_are_ignored_silently()
    {
        var lines = await PaloLines();
        var text = string.Join("\n", lines.Select(l => l + ",,")) + "\n,,,\n\n";
        var input = await Read(".csv", text);
        Assert.Equal(lines.Length - 1, input.Rules.Count);
        Assert.Empty(input.ImportWarnings);
    }

    [Fact]
    public async Task Blank_and_repeated_headers_are_renamed_with_a_note()
    {
        var lines = await PaloLines();
        var text = string.Join("\n", lines.Select((l, i) => l + (i == 0 ? ",,Action" : ",owner,allow")));
        var input = await Read(".csv", text);
        Assert.Contains(input.ImportWarnings, w => w.Contains("Renamed 2 column header(s)") && w.Contains("'Action (2)'") && w.Contains("'Column "));
        Assert.Equal("allow", input.Rules[0].Get("Action"));
    }

    [Fact]
    public async Task A_file_open_in_another_program_can_still_be_read()
    {
        var path = Path.Combine(Path.GetTempPath(), Guid.NewGuid() + ".csv");
        File.Copy(Fixture("palo.csv"), path);
        try
        {
            // Excel holds files open for writing and allows others to read.
            using var held = new FileStream(path, FileMode.Open, FileAccess.ReadWrite, FileShare.ReadWrite);
            var input = await PolicyReader.ReadAsync(path);
            Assert.NotEmpty(input.Rules);
        }
        finally { File.Delete(path); }
    }

    [Fact]
    public async Task Vendor_selection_that_contradicts_the_headers_is_explained()
    {
        var ex = await Rejects(".csv", string.Join("\n", await PaloLines()), FirewallVendor.Fortinet);
        Assert.Contains("look like a Palo Alto export, but Fortinet is selected", ex.Message);
    }

    [Theory]
    [InlineData(".xml", "<?xml version=\"1.0\"?>\n<config><devices><entry/></devices></config>", "PAN-OS XML configuration")]
    [InlineData(".txt", "<response status=\"success\"><result><config><mgt-config/></config></result></response>", "PAN-OS XML configuration")]
    [InlineData(".txt", "set rulebase security rules allow-web from trust\nset rulebase security rules allow-web to untrust\n", "set-format")]
    [InlineData(".xml", "<policies><rule/></policies>", "XML files are not supported")]
    [InlineData(".xls", "not really excel", "save it as .xlsx or .csv")]
    [InlineData(".pdf", "%PDF-1.7", "'.pdf' files are not supported")]
    [InlineData(".txt", "   \n  \n", "contains no text")]
    public async Task Unsupported_formats_say_how_to_get_a_readable_capture(string extension, string content, string expected)
    {
        var ex = await Rejects(extension, content);
        Assert.Contains(expected, ex.Message);
    }

    [Fact]
    public async Task Damaged_workbook_is_explained()
    {
        var ex = await Rejects(".xlsx", "this is not a zip package");
        Assert.Contains("workbook could not be opened", ex.Message);
    }

    private const string FortiWeb = """
        config firewall policy
            edit 1
                set name "web"
                set srcintf "port1"
                set dstintf "port2"
                set srcaddr "all"
                set dstaddr "10.0.0.5"
                set action accept
                set service "HTTPS"
                set logtraffic all
            next
        end
        """;

    private const string FortiPolicies = """
        config firewall policy
            edit 1
                set name "web"
                set srcintf "port1"
                set dstintf "port2"
                set srcaddr "all"
                set dstaddr "10.0.0.5"
                set action accept
                set service "HTTPS"
                set logtraffic all
            next
            edit 2
                set name "half"
                set srcintf "port1"
                set action accept
        """;

    [Fact]
    public void Cut_off_FortiOS_capture_keeps_complete_policies_and_explains_the_rest()
    {
        var input = FortiConfigParser.Parse(FortiPolicies);
        var rule = Assert.Single(input.Rules);
        Assert.Equal("web", rule.Name);
        Assert.Contains(input.ImportWarnings, w => w.Contains("may be cut off") && w.Contains("edit 2"));
        Assert.Contains(input.ImportWarnings, w => w.Contains("Left out 1 incomplete firewall policy entry (2)"));
    }

    [Fact]
    public void Stray_FortiOS_closers_are_reported_not_fatal()
    {
        var input = FortiConfigParser.Parse(FortiWeb + "\nnext\nend\n");
        Assert.Single(input.Rules);
        Assert.Contains(input.ImportWarnings, w => w.Contains("did not match an open section"));
    }

    [Fact]
    public void Multi_line_quoted_FortiOS_values_do_not_break_the_structure()
    {
        var raw = """
            config system replacemsg admin "pre_admin-disclaimer-text"
                set buffer "Authorised use only.
            next
            end of notice"
            end
            config system global
                set admintimeout 5
                set pre-login-banner enable
            end
            """ + "\n" + FortiWeb;
        var input = FortiConfigParser.Parse(raw);
        Assert.Single(input.Rules);
        Assert.Empty(input.ImportWarnings);
        Assert.Equal("Pass", input.Cis!["login_banner"].Status);
        Assert.Equal("Pass", input.Cis["idle_timeout"].Status);
    }

    [Fact]
    public void Cut_off_PAN_OS_capture_is_a_warning()
    {
        var raw = File.ReadAllText(Fixture("panos.txt"));
        var cut = raw[..raw.LastIndexOf('}')];
        var input = PanosParser.Parse(cut);
        Assert.NotEmpty(input.Rules);
        Assert.Contains(input.ImportWarnings, w => w.Contains("unclosed braces"));
        Assert.Contains(ReviewEngine.Analyze(input, "Cut").CoverageNotes, n => n.Contains("unclosed braces"));
    }
}
