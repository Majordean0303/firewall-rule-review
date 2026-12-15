using Avalonia.Headless.XUnit;
using FirewallReview.Desktop;
using Xunit;

namespace FirewallReview.UiTests;

/// <summary>Regression tests from the 2026-12-14 branch review (docs/review-2026-12-14-import-resilience.md).</summary>
public class UiRegressionTests
{
    private static string Fixture(string name) => Path.Combine(AppContext.BaseDirectory, "Fixtures", name);

    private const string Conf = """
        config firewall policy
            edit 3
                set name "web"
                set srcintf "lan"
                set dstintf "wan"
                set srcaddr "10.0.0.0/24"
                set dstaddr "10.9.0.5"
                set action accept
                set service "HTTPS"
                set logtraffic all
            next
        end
        """;

    private static async Task<(MainViewModel Model, string Dir, string Conf, string Counters)> ReviewWithCounters()
    {
        var dir = Directory.CreateTempSubdirectory().FullName;
        var conf = Path.Combine(dir, "edge.conf");
        var counters = Path.Combine(dir, "hits.csv");
        await File.WriteAllTextAsync(conf, Conf);
        await File.WriteAllTextAsync(counters, "ID,Hit Count\n3,0\n");
        var model = new MainViewModel();
        await model.LoadAsync(conf);
        await model.AddHitCountersAsync(counters);
        Assert.Equal("0", model.Rows.Single().Hits);
        return (model, dir, conf, counters);
    }

    // Finding 8: a failed open leaves the review on screen, its Reload target and its counters as they were.
    [AvaloniaFact]
    public async Task A_failed_open_keeps_the_shown_file_its_reload_target_and_its_counters()
    {
        var (model, dir, conf, counters) = await ReviewWithCounters();
        try
        {
            await model.LoadAsync(Path.Combine(dir, "other-site.conf")); // does not exist
            Assert.Contains("The previous review is still shown.", model.NoticeMessage);
            Assert.Equal("edge.conf", model.Filename);
            // F5 retries the file that failed (the vendor may have been the problem); the review stays put.
            Assert.Contains("other-site.conf", model.ReloadTip);
            await model.ReloadAsync();
            Assert.Equal("edge.conf", model.Filename);

            // Reopening the shown file keeps the counters added for it before the failed open.
            await model.LoadAsync(Path.Combine(dir, "other-site.conf"));
            await model.LoadAsync(conf);
            Assert.Equal("0", model.Rows.Single().Hits);

            // Adding counters after a failed open describes the rules on screen, not the file that failed.
            await model.LoadAsync(Path.Combine(dir, "other-site.conf"));
            await model.AddHitCountersAsync(counters);
            Assert.Equal("edge.conf", model.Filename);
        }
        finally { Directory.Delete(dir, true); }
    }

    [AvaloniaFact]
    public async Task Counters_added_for_one_file_are_not_applied_to_another()
    {
        var (model, dir, _, _) = await ReviewWithCounters();
        try
        {
            var other = Path.Combine(dir, "branch.conf");
            await File.WriteAllTextAsync(other, Conf);
            await model.LoadAsync(other);
            Assert.Equal("branch.conf", model.Filename);
            Assert.Equal("unknown", model.Rows.Single().Hits);
        }
        finally { Directory.Delete(dir, true); }
    }

    [AvaloniaFact]
    public async Task A_new_import_resets_the_alert_filter_to_show_every_alert()
    {
        var model = new MainViewModel();
        await model.LoadAsync(Fixture("palo.csv"));
        var all = model.AlertRows.Count;
        model.SelectedAlertType = "Rule lifecycle";
        Assert.True(model.AlertRows.Count < all);
        await model.LoadAsync(Fixture("palo.csv"));
        Assert.Equal("All types", model.SelectedAlertType);
        Assert.Equal(all, model.AlertRows.Count);
    }

    [AvaloniaFact]
    public async Task Going_to_the_covering_rule_clears_a_search_that_would_hide_it()
    {
        var model = new MainViewModel();
        await model.LoadAsync(Fixture("palo.csv"));
        var shadowed = model.Rows.First(r => r.HasCoveringRule);
        var covering = shadowed.CoveringRule!;
        model.SelectedRule = shadowed;
        model.Search = shadowed.Name;
        Assert.DoesNotContain(model.Rows, r => r.Rule.Position == covering.Position);
        model.GoToCoveringRuleCommand.Execute(null);
        Assert.Equal("", model.Search);
        Assert.Equal(covering.Position, model.SelectedRule?.Rule.Position);
    }

    // 2026-12-15 review: export buttons stayed enabled during a reload, and the export was then dropped without a word.
    [AvaloniaFact]
    public async Task Exports_wait_while_a_review_is_loading()
    {
        var model = new MainViewModel();
        Assert.False(model.CanExport);
        await model.LoadAsync(Fixture("palo.csv"));
        Assert.True(model.CanExport);
        var changed = new List<string?>();
        model.PropertyChanged += (_, e) => changed.Add(e.PropertyName);
        model.IsBusy = true;
        Assert.False(model.CanExport);
        Assert.Contains(nameof(MainViewModel.CanExport), changed);
        model.IsBusy = false;
        Assert.True(model.CanExport);
    }

    [AvaloniaFact]
    public async Task The_compliance_summary_counts_in_plain_english()
    {
        var model = new MainViewModel();
        await model.LoadAsync(Fixture("palo.csv"));
        Assert.DoesNotContain(" 1 manual reviews", model.AuditSummary);
        Assert.DoesNotContain(" 1 findings", model.AuditSummary);
    }
}
