namespace FirewallReview.Desktop.Services;

/// <summary>
/// Release channel compiled into this build. Local lab betas are built with /p:LocalBeta=true,
/// which defines LOCAL_BETA: they never check the public update manifest and keep their settings
/// and logs apart from the stable app installed on the same machine.
/// </summary>
public static class BuildChannel
{
#if LOCAL_BETA
    public const bool IsLocalBeta = true;
#else
    public const bool IsLocalBeta = false;
#endif

    /// <summary>Folder under %APPDATA% for settings and logs.</summary>
    public const string AppDataFolderName = IsLocalBeta ? "FirewallRuleReviewBeta" : "FirewallRuleReview";
}
