using Avalonia.Controls;
using Avalonia.Controls.Presenters;
using Avalonia.Headless.XUnit;
using Avalonia.Threading;
using Avalonia.VisualTree;
using FirewallReview.Desktop;
using FirewallReview.Desktop.Services;
using FluentAvalonia.UI.Controls;
using Xunit;

namespace FirewallReview.UiTests;

/// <summary>Moving between findings and rules, saved preferences, export naming and hit counters.</summary>
public class ReviewFlowTests
{
    private static string Fixture(string name) => Path.Combine(AppContext.BaseDirectory, "Fixtures", name);

    private static async Task<MainViewModel> Loaded()
    {
        var model = new MainViewModel();
        await model.LoadAsync(Fixture("palo.csv"));
        Assert.True(model.HasReport);
        return model;
    }

    [AvaloniaFact]
    public async Task Start_page_offers_one_way_in_until_a_file_is_reviewed()
    {
        var model = new MainViewModel();
        Assert.Equal(0, model.ActiveWorkbenchTabIndex);
        Assert.Equal("Rules", model.PageTitle);
        Assert.True(model.ShowEmptyState);   // no empty grids or filters with nothing to choose
        Assert.False(model.ShowPages);

        model.OpenEvidenceGuideCommand.Execute(null);
        Assert.False(model.ShowEmptyState);  // the Evidence guide has content before any import

        model.ActiveWorkbenchTabIndex = 3;
        Assert.True(model.ShowEmptyState);
        await model.LoadAsync(Fixture("palo.csv"));
        Assert.False(model.ShowEmptyState);
        Assert.True(model.ShowPages);
        Assert.Contains("Access scope", model.AlertTypeOptions);
    }

    [AvaloniaFact]
    public async Task Alert_and_compliance_links_open_only_their_rules()
    {
        var model = await Loaded();
        model.SelectedAlertType = "All types";
        model.SelectedAlert = model.AlertRows.First(a => a.Id == "ALT-NET-002");
        Assert.True(model.CanShowAlertRules);
        model.ShowAlertRulesCommand.Execute(null);
        Assert.Equal(0, model.ActiveWorkbenchTabIndex);
        Assert.True(model.HasFocus);
        Assert.StartsWith("ALT-NET-002", model.FocusLabel);
        Assert.Equal(model.SelectedAlert.AffectedPositions, model.Rows.Select(r => r.Rule.Position));

        model.ClearFocusCommand.Execute(null);
        Assert.False(model.HasFocus);
        Assert.Equal(8, model.Rows.Count);

        model.SelectedAudit = model.ComplianceRows.First(c => c.Check == "NET-04");
        Assert.True(model.CanShowAuditRules);
        model.ShowAuditRulesCommand.Execute(null);
        Assert.Equal(model.SelectedAudit!.AffectedPositions, model.Rows.Select(r => r.Rule.Position));

        // Picking a view in the category list replaces the focus.
        model.SelectedCategoryItem = model.CategoryItems.First(c => c.Key == "High Risk");
        Assert.False(model.HasFocus);
        Assert.Equal("High Risk", model.Category);
    }

    [AvaloniaFact]
    public async Task Score_strip_and_covering_rule_jump_select_the_right_rules()
    {
        var model = await Loaded();
        model.ShowCategoryViewCommand.Execute("Medium Risk");
        Assert.Equal("Medium Risk", model.Category);
        Assert.All(model.Rows, r => Assert.Equal("Medium", r.Risk));
        Assert.Equal("Medium risk", model.SelectedCategoryItem!.Label);
        Assert.Equal(6, model.ScoreDomains.Count);

        model.ShowCategoryViewCommand.Execute("Shadowed Rules");
        var shadowed = model.Rows.First();
        model.SelectedRule = shadowed;
        Assert.True(shadowed.HasCoveringRule);
        Assert.Contains(shadowed.FindingItems, f => f.Title.Contains("Shadow"));
        model.GoToCoveringRuleCommand.Execute(null);
        Assert.Equal("Master Sheet", model.Category);
        Assert.Equal(shadowed.CoveringRule!.Position, model.SelectedRule!.Rule.Position);
    }

    [AvaloniaFact]
    public async Task Category_labels_are_plain_and_counted()
    {
        var model = await Loaded();
        Assert.Equal("All rules (8)", model.CategoryItems[0].Display);
        Assert.Contains(model.CategoryItems, c => c.Key == "Profile None" && c.Label == "No inspection profile");
        Assert.Equal(model.CategoryItems.Count, model.Categories.Count);
    }

    [AvaloniaFact]
    public void Findings_are_split_into_severity_title_and_detail()
    {
        var item = FindingItem.Parse("[HIGH] Unrestricted Source Address (any/all): Permits traffic from any IP address.");
        Assert.Equal(("High", "Unrestricted Source Address (any/all)", "Permits traffic from any IP address."), (item.Severity, item.Title, item.Detail));
        Assert.Equal("Note", FindingItem.Parse("No finding in the policy fields evaluated.").Severity);
    }

    [AvaloniaFact]
    public async Task Export_names_use_site_view_and_date_and_offer_file_actions()
    {
        var model = await Loaded();
        model.Site = "DC / Edge: FW 1";
        var today = DateTime.Now.ToString("yyyy-MM-dd");
        Assert.Equal($"DC-Edge-FW-1-{today}.pdf", model.SuggestedFileName("pdf"));
        // Everything Windows refuses is replaced on every system, also characters nobody sees.
        foreach (var refused in "<>:\"/\\|?*".Concat(Enumerable.Range(1, 31).Select(code => (char)code)))
        {
            model.Site = $"a{refused}b";
            Assert.Equal($"a-b-{today}.pdf", model.SuggestedFileName("pdf"));
        }
        model.Site = "DC / Edge: FW 1";
        model.ShowCategoryViewCommand.Execute("High Risk");
        Assert.Equal($"DC-Edge-FW-1-high-risk-{today}.csv", model.SuggestedFileName("csv"));

        var path = Path.Combine(Path.GetTempPath(), Guid.NewGuid() + ".md");
        try
        {
            await model.ExportAsync(path);
            Assert.Equal(InfoBarSeverity.Success, model.NoticeSeverity);
            Assert.True(model.NoticeShowsFileActions);
            Assert.Equal(path, model.NoticeMessage);
        }
        finally { File.Delete(path); }
    }

    [AvaloniaFact]
    public void Preferences_are_saved_and_restored()
    {
        var path = Path.Combine(Path.GetTempPath(), Guid.NewGuid() + ".json");
        try
        {
            var state = new AppState();
            var model = new MainViewModel(state, new UpdateService(), new NavigationService());
            SettingsStore.Attach(state, model, path);
            state.SetTheme(2);
            state.StepUiScale(true);
            model.Site = "Branch FW";
            model.VendorIndex = 2;

            var restoredState = new AppState();
            var restored = new MainViewModel(restoredState, new UpdateService(), new NavigationService());
            SettingsStore.Attach(restoredState, restored, path);
            Assert.Equal(2, restoredState.CurrentThemeIndex);
            Assert.Equal(-1, restoredState.CurrentUiScaleIndex);
            Assert.Equal(state.CurrentUiScale, restoredState.CurrentUiScale);
            Assert.Equal("Branch FW", restored.Site);
            Assert.Equal(2, restored.VendorIndex);

            File.WriteAllText(path, "{ not json");
            Assert.Equal(new UserSettings(), SettingsStore.Load(path));
        }
        finally
        {
            File.Delete(path);
            Avalonia.Application.Current!.RequestedThemeVariant = Avalonia.Styling.ThemeVariant.Dark;
        }
    }

    [AvaloniaFact]
    public async Task Hit_counters_can_be_added_to_a_configuration_import_and_survive_reload()
    {
        var conf = Path.Combine(Path.GetTempPath(), Guid.NewGuid() + ".conf");
        var counters = Path.Combine(Path.GetTempPath(), Guid.NewGuid() + ".csv");
        await File.WriteAllTextAsync(conf, """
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
            """);
        await File.WriteAllTextAsync(counters, "ID,Hit Count\n3,0\n");
        try
        {
            var model = new MainViewModel();
            await model.LoadAsync(conf);
            Assert.True(model.CanAddHitCounters);
            Assert.True(model.NoticeShowsHitCounters);

            await model.AddHitCountersAsync(counters);
            Assert.False(model.CanAddHitCounters);
            Assert.Equal("Hit counters added", model.NoticeTitle);
            Assert.Equal("0", model.Rows.Single().Hits);

            await model.ReloadAsync();
            Assert.Equal("0", model.Rows.Single().Hits);
            Assert.False(model.CanAddHitCounters);
        }
        finally
        {
            File.Delete(conf);
            File.Delete(counters);
        }
    }

    [AvaloniaTheory]
    [InlineData("disable", false)]
    [InlineData("enable", true)]
    public async Task Hit_counters_are_only_asked_for_when_a_rule_is_active(string status, bool asks)
    {
        const string policy = "config firewall policy\nedit 1\nset name \"web\"\nset srcintf \"lan\"\nset dstintf \"wan\"\nset srcaddr \"app\"\nset dstaddr \"web\"\nset action accept\nset service \"HTTPS\"\nset status {0}\nnext\nend\n";
        // The second file ends in a stray line, so the notice lists an import note instead of the plain text.
        foreach (var text in new[] { policy, policy + "end\n" })
        {
            var conf = Path.Combine(Path.GetTempPath(), Guid.NewGuid() + ".conf");
            await File.WriteAllTextAsync(conf, string.Format(text, status));
            try
            {
                var model = new MainViewModel();
                await model.LoadAsync(conf);
                Assert.True(model.HasReport);
                Assert.Equal(asks, model.CanAddHitCounters);
                Assert.Equal(asks, model.NoticeShowsHitCounters);
                Assert.DoesNotContain("0 active rules", model.NoticeMessage);
            }
            finally { File.Delete(conf); }
        }
    }

    [AvaloniaFact]
    public async Task A_file_with_counters_and_only_disabled_rules_does_not_ask_for_counters()
    {
        var csv = Path.Combine(Path.GetTempPath(), Guid.NewGuid() + ".csv");
        await File.WriteAllTextAsync(csv, "Policy,Name,Status,From,To,Source,Destination,Service,Action,Security Profiles,Log,Hit Count\n1,web,disable,lan,wan,app,web,HTTPS,accept,default,all,5\n");
        try
        {
            var model = new MainViewModel();
            await model.LoadAsync(csv);
            Assert.True(model.HasReport);
            Assert.False(model.CanAddHitCounters);
            Assert.False(model.NoticeShowsHitCounters);
            Assert.DoesNotContain("hit counter", model.NoticeMessage);
        }
        finally { File.Delete(csv); }
    }

    [AvaloniaFact]
    public async Task Side_navigation_is_the_only_page_selector()
    {
        var window = new MainWindow();
        try
        {
            window.Show();
            var model = Assert.IsType<MainViewModel>(window.DataContext);
            await model.LoadAsync(Fixture("palo.csv"));
            model.ActiveWorkbenchTabIndex = 3;
            Dispatcher.UIThread.RunJobs();
            var nav = window.GetVisualDescendants().OfType<NavigationView>().First();
            Assert.Equal("Tab:3", (nav.SelectedItem as NavigationViewItem)?.Tag);
            Assert.Equal("Review alerts", model.PageTitle);

            // One entry per page and no Settings or duplicate "Policy Review" entry.
            var tags = nav.MenuItems.Concat(nav.FooterMenuItems).OfType<NavigationViewItem>().Select(i => i.Tag as string).ToArray();
            Assert.Equal(new[] { "Tab:0", "Tab:3", "Tab:1", "Tab:4", "Tab:2", "About" }, tags);

            // The workspace keeps no tab strip of its own.
            window.UpdateLayout();
            var tabs = window.GetVisualDescendants().OfType<TabControl>().First(t => t.Name == "ReviewTabs");
            var strip = tabs.GetVisualDescendants().OfType<ItemsPresenter>().First(p => p.Name == "PART_ItemsPresenter");
            Assert.False(strip.IsVisible);
        }
        finally { window.Close(); }
    }

    /// <summary>Every secret is invented. The Evidence pane and "Copy evidence" show this text.</summary>
    [AvaloniaTheory]
    [InlineData("password for site A is Zebratwo, for site B is Zebrathree")]
    [InlineData("PSK used is Zebra")]
    [InlineData("PSK\nZebra")]
    [InlineData("PresharedKey = Zebra")]
    [InlineData("Zebra is the PSK")]
    public async Task Evidence_hides_the_secret_of_a_comment_and_keeps_the_other_fields(string comment)
    {
        var csv = Path.Combine(Path.GetTempPath(), Guid.NewGuid() + ".csv");
        await File.WriteAllTextAsync(csv, "Name,Source Address,Destination Address,Service,Action,URL Category,Description,Tags\n" +
            $"Password reset portal,192.0.2.1,198.51.100.1,tcp-443,allow,any,\"{comment}\",last field\n");
        try
        {
            var model = new MainViewModel();
            await model.LoadAsync(csv);
            var evidence = Assert.Single(model.Rows).Evidence;
            Assert.DoesNotContain("Zebra", evidence);
            Assert.Contains("[REDACTED]", evidence);
            Assert.Contains("Name: Password reset portal", evidence);
            Assert.Contains("Tags: last field", evidence);

            // Text that did not come through an import is hidden here too.
            var rule = new FirewallReview.Core.PolicyRule(1, new() { ["Name"] = "Password reset portal", ["Description"] = comment, ["Service"] = "tcp-443" });
            var direct = new RuleRow(rule, "High", FirewallReview.Core.FirewallVendor.PaloAlto, ["[HIGH] Broad rule"]).Evidence;
            Assert.DoesNotContain("Zebra", direct);
            Assert.Contains("Service: tcp-443", direct);
            Assert.Contains("[HIGH] Broad rule", direct);
        }
        finally { File.Delete(csv); }
    }

    /// <summary>Every secret is invented. Columns named after one, setting columns and findings.</summary>
    [AvaloniaFact]
    public async Task Evidence_hides_secrets_in_named_columns_settings_and_findings()
    {
        var csv = Path.Combine(Path.GetTempPath(), Guid.NewGuid() + ".csv");
        await File.WriteAllTextAsync(csv, "Name,Source Address,Destination Address,Service,Action,URL Category,Password,Token,SNMP Community,PSK,Source User,Tags\n" +
            "r1,192.0.2.1,198.51.100.1,tcp-443,allow,any,Zebracol,Zebratok,Zebrasnmp,Zebrapsk,ops secret=Zebrauser staff,last field\n");
        try
        {
            var model = new MainViewModel();
            await model.LoadAsync(csv);
            var row = Assert.Single(model.Rows);
            Assert.All(row.Rule.Fields.Values, value => Assert.DoesNotContain("Zebra", value));
            Assert.DoesNotContain("Zebra", row.Evidence);
            Assert.Contains("Password: [REDACTED]", row.Evidence);
            Assert.Contains("Source User: ops secret=[REDACTED] staff", row.Evidence);
            Assert.Contains("Tags: last field", row.Evidence);

            // Text that did not come through an import is hidden here too.
            foreach (var (column, value) in new[] { ("Password", "Zebra"), ("SNMP Community", "Zebra"), ("PSK", "Zebra"), ("Source User", "ops password=Zebra"), ("Profile", "token: Zebra"), ("Name", "web secret=Zebra") })
            {
                var rule = new FirewallReview.Core.PolicyRule(1, new() { [column] = value, ["Service"] = "tcp-443" });
                var direct = new RuleRow(rule, "High", FirewallReview.Core.FirewallVendor.PaloAlto).Evidence;
                Assert.DoesNotContain("Zebra", direct);
                Assert.Contains(column + ": ", direct);
                Assert.Contains("Service: tcp-443", direct);
            }
            var clean = new FirewallReview.Core.PolicyRule(1, new() { ["Service"] = "tcp-443" });
            var finding = new RuleRow(clean, "High", FirewallReview.Core.FirewallVendor.PaloAlto, ["[HIGH] Broad rule, password=Zebra", "[LOW] community: Zebra"]).Evidence;
            Assert.DoesNotContain("Zebra", finding);
            Assert.Contains("[HIGH] Broad rule, password=[REDACTED]", finding);
        }
        finally { File.Delete(csv); }
    }
}
