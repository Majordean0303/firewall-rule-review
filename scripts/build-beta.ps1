param(
    [Parameter(Mandatory = $true)]
    [ValidatePattern('^\d+\.\d+\.\d+-beta\.\d+$')]
    [string]$Version,
    [switch]$SkipTests,
    [switch]$KeepOlderBetas
)

# Local lab beta: builds artifacts/beta/<Version>/ only.
# Never touches dist/, dist/update_manifest.json, CHANGELOG.md or git tags, and uploads nothing.
# The installer uses the BetaBuild AppId, so it installs side by side with the stable release.
# Built with /p:LocalBeta=true: the in-app update check is off, and settings and logs live in
# %APPDATA%\FirewallRuleReviewBeta instead of the stable app's folder.

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$ProjectFile = Join-Path $Root "FirewallReview.Desktop\FirewallReview.Desktop.csproj"
$TestProjects = @(
    (Join-Path $Root "FirewallReview.Tests\FirewallReview.Tests.csproj"),
    (Join-Path $Root "FirewallReview.UiTests\FirewallReview.UiTests.csproj")
)
$ExeName = "FirewallRuleReview"
$BetaRoot = Join-Path $Root "artifacts\beta"
$Out = Join-Path $BetaRoot $Version
$AppDir = Join-Path $Out "app"

# 2.2.0-beta.1 -> 2.2.0.1 (Windows file versions must be numeric).
$m = [regex]::Match($Version, '^(\d+\.\d+\.\d+)-beta\.(\d+)$')
$NumericVersion = "$($m.Groups[1].Value).$($m.Groups[2].Value)"
$AssemblyVersion = "$($m.Groups[1].Value).0"

# Prefer the per-user SDK: the machine-wide dotnet on this PATH may have no SDK installed.
$Dotnet = "dotnet"
$localDotnet = Join-Path $env:LOCALAPPDATA "Microsoft\dotnet\dotnet.exe"
if ($env:DOTNET_EXE -and (Test-Path $env:DOTNET_EXE)) { $Dotnet = $env:DOTNET_EXE }
elseif (Test-Path $localDotnet) { $Dotnet = $localDotnet }

$iscc = @("${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe", "${env:ProgramFiles}\Inno Setup 6\ISCC.exe", "${env:LOCALAPPDATA}\Programs\Inno Setup 6\ISCC.exe") |
    Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $iscc) { throw "Inno Setup 6 (ISCC.exe) not found." }

$branch = (git -C $Root rev-parse --abbrev-ref HEAD).Trim()
$commit = (git -C $Root rev-parse --short HEAD).Trim()
$dirty = [bool](git -C $Root status --porcelain)
Write-Host "Beta $Version from $branch@$commit$(if ($dirty) { ' (uncommitted changes!)' })" -ForegroundColor Cyan

if (-not $SkipTests) {
    foreach ($project in $TestProjects) {
        Write-Host "`n>>> Running tests: $(Split-Path $project -Leaf)" -ForegroundColor Yellow
        & $Dotnet test $project -c Release --nologo
        if ($LASTEXITCODE -ne 0) { throw "Tests failed; beta not built." }
    }
}

if (Test-Path $Out) { Remove-Item -Recurse -Force $Out }
New-Item -ItemType Directory -Force -Path $AppDir | Out-Null

Write-Host "`n>>> Publishing win-x64 (LocalBeta)" -ForegroundColor Yellow
$publishOut = Join-Path $Root "FirewallReview.Desktop\bin\Release\net10.0\win-x64\publish"
if (Test-Path $publishOut) { Remove-Item -Recurse -Force $publishOut }
& $Dotnet publish $ProjectFile -c Release -r win-x64 --self-contained true --nologo `
    /p:PublishSingleFile=true /p:EnableCompressionInSingleFile=true /p:IncludeNativeLibrariesForSelfExtract=true `
    /p:SatelliteResourceLanguages=en /p:DebugType=none /p:DebugSymbols=false /p:IncludeSourceRevisionId=false `
    /p:LocalBeta=true /p:Version=$Version /p:AssemblyVersion=$AssemblyVersion /p:FileVersion=$NumericVersion
if ($LASTEXITCODE -ne 0) { throw "Publish failed." }
Get-ChildItem $publishOut | ForEach-Object { Copy-Item $_.FullName -Destination $AppDir -Recurse -Force }
Get-ChildItem $AppDir -Recurse -Include *.pdb, *.cs, *.sln, *.csproj | Remove-Item -Force
if (-not (Test-Path (Join-Path $AppDir "$ExeName.exe"))) { throw "Published executable missing." }

Write-Host "`n>>> Building side-by-side beta installer" -ForegroundColor Yellow
Push-Location $Root
try {
    & $iscc /DBetaBuild "/DMyAppVersion=$Version" "/DMyAppFileVersion=$NumericVersion" "/DMyAppSourceDir=$AppDir" "/DMyAppOutputDir=$Out" "installer.iss" /Q
    if ($LASTEXITCODE -ne 0) { throw "Inno Setup compilation failed." }
} finally { Pop-Location }
$setup = Join-Path $Out "${ExeName}_Setup_v$Version.exe"
if (-not (Test-Path $setup)) { throw "Beta installer missing: $setup" }

$zip = Join-Path $Out "$ExeName-$Version-win-x64.zip"
Compress-Archive -Path "$AppDir\*" -DestinationPath $zip -CompressionLevel Optimal

$checklist = Join-Path $Root "docs\manual-test-checklist.md"
if (Test-Path $checklist) { Copy-Item $checklist (Join-Path $Out "BETA-TEST-PLAN.md") }
@"
Firewall Rule Review $Version (local lab beta)
Built from $branch@$commit on $(Get-Date -Format 'yyyy-MM-dd HH:mm')$(if ($dirty) { ' WITH UNCOMMITTED CHANGES' })

Install: run ${ExeName}_Setup_v$Version.exe. It installs as "Firewall Rule Review (Local Beta)"
in %LOCALAPPDATA%\Programs\FirewallRuleReviewBeta, next to the stable app, and does not replace it.
Uninstall it from Windows Settings > Apps.
Portable: unzip $ExeName-$Version-win-x64.zip and run $ExeName.exe.
The in-app update check is turned off in this build. Settings and logs are kept in
%APPDATA%\FirewallRuleReviewBeta, apart from the stable app.
Unsigned and not obfuscated: Windows SmartScreen will warn; choose More info > Run anyway.
Test plan: BETA-TEST-PLAN.md. Verify downloads against SHA256SUMS.txt.
"@ | Set-Content -Encoding utf8 (Join-Path $Out "BETA-TEST.txt")

Get-ChildItem $Out -File | Where-Object Name -ne "SHA256SUMS.txt" | Sort-Object Name | ForEach-Object {
    "$((Get-FileHash $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant())  $($_.Name)"
} | Set-Content -Encoding ascii (Join-Path $Out "SHA256SUMS.txt")

if (-not $KeepOlderBetas) {
    Get-ChildItem $BetaRoot -Directory | Where-Object Name -ne $Version | Remove-Item -Recurse -Force
}

$info = [Diagnostics.FileVersionInfo]::GetVersionInfo((Join-Path $AppDir "$ExeName.exe"))
Write-Host "`nBeta ready in $Out (nothing uploaded; dist/ and update manifest untouched)" -ForegroundColor Green
Write-Host "  ProductVersion: $($info.ProductVersion)   FileVersion: $($info.FileVersion)"
Get-ChildItem $Out -File | Format-Table Name, @{ n = "MB"; e = { [math]::Round($_.Length / 1MB, 2) } } -AutoSize
