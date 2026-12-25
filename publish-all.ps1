param(
    [ValidateSet("all", "win", "mac", "linux", "win-x64", "osx-arm64", "osx-x64", "linux-x64", "linux-arm64")]
    [string]$Target = "win",
    [string]$Configuration = "Release",
    [string]$Version,
    [switch]$SkipTests,
    [ValidatePattern('^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$')][string]$Repo = "LazyAutomatar/Firewall-Rule-Review"
)

# Local production build: self-contained single-file packages, Inno Setup installer and
# update_manifest.json in dist/. Nothing is uploaded; publishing a GitHub release is a separate, manual step.

$ErrorActionPreference = "Stop"
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$ProjectDir = Join-Path $ScriptDir "FirewallReview.Desktop"
$ProjectFile = Join-Path $ProjectDir "FirewallReview.Desktop.csproj"
$DistDir = Join-Path $ScriptDir "dist"
$ExeBase = "FirewallRuleReview"
$AppTitle = "Firewall Rule Review"

if (-not $Version) {
    [xml]$project = Get-Content $ProjectFile -Raw
    # Only one of the property groups names the version; the others add spaces.
    $Version = ([string]$project.Project.PropertyGroup.Version).Trim()
}
if ($Version -notmatch '^\d+\.\d+\.\d+(-[0-9A-Za-z.]+)?$') { throw "Invalid release version '$Version'." }

function Get-DotNet {
    $candidates = @(Get-Command dotnet -CommandType Application -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source)
    # The usual Windows folders; these variables do not exist on Linux or macOS.
    if ($env:LOCALAPPDATA) { $candidates += Join-Path $env:LOCALAPPDATA "Microsoft\dotnet\dotnet.exe" }
    if ($env:ProgramFiles) { $candidates += Join-Path $env:ProgramFiles "dotnet\dotnet.exe" }
    $candidates = $candidates | Where-Object { $_ -and (Test-Path $_) } | Select-Object -Unique
    foreach ($candidate in $candidates) {
        $sdks = & $candidate --list-sdks 2>$null
        if ($sdks -match '^10\.') { return $candidate }
    }
    throw ".NET 10 SDK not found. Install it from https://dotnet.microsoft.com/download."
}

function Get-InnoCompiler {
    $possiblePaths = @(
        "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe",
        "${env:ProgramFiles}\Inno Setup 6\ISCC.exe",
        "${env:LOCALAPPDATA}\Programs\Inno Setup 6\ISCC.exe"
    )
    foreach ($p in $possiblePaths) { if (Test-Path $p) { return $p } }
    $innoCmd = Get-Command "iscc" -ErrorAction SilentlyContinue
    if ($innoCmd) { return $innoCmd.Source }
    return $null
}

function Get-ReleaseNotes([string]$ForVersion) {
    $changelog = Join-Path $ScriptDir "CHANGELOG.md"
    if (-not (Test-Path $changelog)) { return "$AppTitle $ForVersion" }
    # Windows PowerShell reads files as ANSI by default, which garbles … and other non-ASCII characters in the notes.
    $lines = Get-Content $changelog -Encoding UTF8
    $start = -1
    for ($i = 0; $i -lt $lines.Count; $i++) {
        if ($lines[$i] -match "^## \[$([regex]::Escape($ForVersion))\]") { $start = $i + 1; break }
    }
    if ($start -lt 0) { return "$AppTitle $ForVersion" }
    $section = [System.Collections.Generic.List[string]]::new()
    for ($i = $start; $i -lt $lines.Count -and $lines[$i] -notmatch '^## \['; $i++) { $section.Add($lines[$i]) }
    return ($section -join "`n").Trim()
}

$DotNet = Get-DotNet
New-Item -ItemType Directory -Force -Path $DistDir | Out-Null

Write-Host "=================================================================" -ForegroundColor Cyan
Write-Host " $AppTitle $Version - local release build" -ForegroundColor Cyan
Write-Host " Target: $Target | Configuration: $Configuration" -ForegroundColor Cyan
Write-Host "=================================================================" -ForegroundColor Cyan

if (-not $SkipTests) {
    Write-Host "`n>>> Running tests..." -ForegroundColor Yellow
    & $DotNet test (Join-Path $ScriptDir "FirewallRuleReview.sln") -c $Configuration
    if ($LASTEXITCODE -ne 0) { throw "Tests failed; release build stopped." }
}

$buildWin = $Target -in @("all", "win", "win-x64")
$buildMacArm = $Target -in @("all", "mac", "osx-arm64")
$buildMacX64 = $Target -in @("all", "mac", "osx-x64")
$buildLinuxX64 = $Target -in @("all", "linux", "linux-x64")
$buildLinuxArm64 = $Target -in @("all", "linux", "linux-arm64")
$results = [System.Collections.Generic.List[PSCustomObject]]::new()

function Add-Result([string]$Platform, [string]$Path) {
    $size = [math]::Round((Get-Item $Path).Length / 1MB, 2)
    $results.Add([PSCustomObject]@{ Platform = $Platform; Package = "dist\" + (Split-Path $Path -Leaf); Size = "$size MB" })
}

function Publish-Rid([string]$Rid) {
    $publishOut = Join-Path $ProjectDir "bin\$Configuration\net10.0\$Rid\publish"
    if (Test-Path $publishOut) { Remove-Item -Recurse -Force $publishOut }
    & $DotNet publish $ProjectFile -c $Configuration -r $Rid --self-contained true `
        /p:PublishSingleFile=true /p:EnableCompressionInSingleFile=true /p:IncludeNativeLibrariesForSelfExtract=true `
        /p:SatelliteResourceLanguages=en /p:DebugType=none /p:DebugSymbols=false /p:IncludeSourceRevisionId=false `
        /p:Version=$Version | Out-Host
    if ($LASTEXITCODE -ne 0) { throw "Build failed for $Rid" }
    return $publishOut
}

function Copy-Clean([string]$From, [string]$To) {
    if (Test-Path $To) { Remove-Item -Recurse -Force $To }
    New-Item -ItemType Directory -Force -Path $To | Out-Null
    Get-ChildItem -Path $From | Where-Object { $_.Extension -notin @(".pdb", ".cs", ".sln") } |
        ForEach-Object { Copy-Item $_.FullName -Destination $To -Recurse -Force }
}

# Every package carries the terms and the third-party notices.
function Copy-Terms([string]$To) {
    foreach ($f in @("EULA.txt", "LICENSE.md", "THIRD-PARTY-NOTICES.txt")) {
        Copy-Item -LiteralPath (Join-Path $ScriptDir $f) -Destination $To -Force
    }
}

if ($buildWin) {
    Write-Host "`n>>> [Windows x64]" -ForegroundColor Yellow
    $out = Publish-Rid "win-x64"
    $winDir = Join-Path $DistDir "win-x64"
    Copy-Clean $out $winDir
    # The installer takes everything in this folder, so the installed folder gets the files too.
    Copy-Terms $winDir

    $winZip = Join-Path $DistDir "$ExeBase-win-x64.zip"
    if (Test-Path $winZip) { Remove-Item -Force $winZip }
    # A ZIP has no licence page, so the terms are also its first file.
    $readFirst = Join-Path $DistDir "!READ-FIRST-TERMS.txt"
    Copy-Item -LiteralPath (Join-Path $ScriptDir "EULA.txt") -Destination $readFirst -Force
    Compress-Archive -Path $readFirst, "$winDir\*" -DestinationPath $winZip -CompressionLevel Optimal
    Remove-Item -LiteralPath $readFirst -Force
    Add-Result "Windows x64 (.zip)" $winZip

    $iscc = Get-InnoCompiler
    if (-not $iscc) { throw "Inno Setup 6 (ISCC.exe) not found; the Windows installer and update manifest need it." }
    Write-Host "`n>>> [Windows installer]" -ForegroundColor Yellow
    & $iscc "/DMyAppVersion=$Version" (Join-Path $ScriptDir "installer.iss") /Q
    if ($LASTEXITCODE -ne 0) { throw "Inno Setup compilation failed." }
    $setupVer = Join-Path $DistDir "${ExeBase}_Setup_v$Version.exe"
    $setupGen = Join-Path $DistDir "${ExeBase}_Setup.exe"
    Copy-Item $setupVer -Destination $setupGen -Force
    Add-Result "Windows installer (.exe)" $setupVer

    $manifest = [ordered]@{
        version = $Version
        title = "$AppTitle $Version"
        releaseNotes = (Get-ReleaseNotes $Version)
        publishedAt = [DateTime]::UtcNow.ToString('o')
        releaseUrl = "https://github.com/$Repo/releases/tag/v$Version"
        downloadUrl = "https://github.com/$Repo/releases/download/v$Version/${ExeBase}_Setup.exe"
        assetName = "${ExeBase}_Setup.exe"
        sha256 = (Get-FileHash $setupGen -Algorithm SHA256).Hash.ToLowerInvariant()
        fileSizeBytes = (Get-Item $setupGen).Length
    }
    # UTF-8 without BOM so any JSON client can read the manifest.
    [System.IO.File]::WriteAllText((Join-Path $DistDir "update_manifest.json"), ($manifest | ConvertTo-Json), [System.Text.UTF8Encoding]::new($false))
    Add-Result "Update manifest" (Join-Path $DistDir "update_manifest.json")
}

# The program and the .sh files must arrive executable (0755), also when the archive is made on Windows.
function Compress-UnixPackage([string]$Tree, [string]$Archive) {
    $files = @(Get-ChildItem -LiteralPath $Tree -Recurse -File)
    foreach ($script in ($files | Where-Object { $_.Extension -eq ".sh" })) {
        $text = [System.IO.File]::ReadAllText($script.FullName).Replace("`r`n", "`n")
        [System.IO.File]::WriteAllText($script.FullName, $text, [System.Text.UTF8Encoding]::new($false))
    }
    function Test-Executable($File) { $File.Name -ceq $ExeBase -or $File.Extension -eq ".sh" }

    if ([System.Environment]::OSVersion.Platform -eq [System.PlatformID]::Win32NT) {
        # Windows files have no Unix mode, so the modes are given to the tar that ships with Windows in an mtree list.
        $index = New-TemporaryFile
        try {
            $entries = @("#mtree") + @(foreach ($file in $files) {
                $relative = $file.FullName.Substring($DistDir.Length).TrimStart('\', '/').Replace('\', '/')
                $escaped = [regex]::Replace($relative, '[\s#=\\]', { param($m) '\' + [Convert]::ToString([int][char]$m.Value, 8).PadLeft(3, '0') })
                $mode = if (Test-Executable $file) { "0755" } else { "0644" }
                $time = ([DateTimeOffset]$file.LastWriteTimeUtc).ToUnixTimeSeconds()
                "./$escaped type=file mode=$mode time=$time"
            })
            [System.IO.File]::WriteAllLines($index.FullName, [string[]]$entries, [System.Text.UTF8Encoding]::new($false))
            Push-Location -LiteralPath $DistDir
            try { & (Join-Path $env:SystemRoot "System32\tar.exe") -czf $Archive --format pax "@$($index.FullName)" }
            finally { Pop-Location }
        } finally { Remove-Item -LiteralPath $index.FullName -Force }
    } else {
        $folders = @($Tree) + @(Get-ChildItem -LiteralPath $Tree -Recurse -Directory | ForEach-Object { $_.FullName })
        foreach ($folder in $folders) { & chmod 0755 $folder }
        foreach ($file in $files) { & chmod $(if (Test-Executable $file) { "0755" } else { "0644" }) $file.FullName }
        # Keep the name of the account that built the package out of the archive.
        $owner = if ($IsLinux) { @("--owner=0", "--group=0", "--numeric-owner") } else { @() }
        & tar @owner -czf $Archive -C $DistDir (Split-Path $Tree -Leaf)
    }
    if ($LASTEXITCODE -ne 0) { throw "Archive creation failed for $Tree" }
}

function Publish-Unix([string]$Rid, [string]$Display, [bool]$IsMac) {
    Write-Host "`n>>> [$Display]" -ForegroundColor Yellow
    $out = Publish-Rid $Rid
    $stage = Join-Path $DistDir $Rid
    if (Test-Path $stage) { Remove-Item -Recurse -Force $stage }
    if ($IsMac) {
        $bundle = Join-Path $stage "$ExeBase.app\Contents"
        Copy-Clean $out (Join-Path $bundle "MacOS")
        New-Item -ItemType Directory -Force -Path (Join-Path $bundle "Resources") | Out-Null
        Copy-Item (Join-Path $ProjectDir "Info.plist") (Join-Path $bundle "Info.plist") -Force
        Copy-Item (Join-Path $ProjectDir "Assets\app.png") (Join-Path $bundle "Resources\app.png") -Force
    } else {
        Copy-Clean $out $stage
        foreach ($f in @("install.sh", "uninstall.sh", "app.png")) {
            Copy-Item (Join-Path $ProjectDir "Assets\$f") (Join-Path $stage $f) -Force
        }
    }
    # On macOS they lie beside the app, outside its signed parts.
    Copy-Terms $stage
    $archive = Join-Path $DistDir "$ExeBase-$Rid.tar.gz"
    if (Test-Path $archive) { Remove-Item -Force $archive }
    Compress-UnixPackage $stage $archive
    Add-Result "$Display (.tar.gz)" $archive
}

if ($buildMacArm) { Publish-Unix "osx-arm64" "macOS Apple Silicon" $true }
if ($buildMacX64) { Publish-Unix "osx-x64" "macOS Intel" $true }
if ($buildLinuxX64) { Publish-Unix "linux-x64" "Linux x64" $false }
if ($buildLinuxArm64) { Publish-Unix "linux-arm64" "Linux ARM64" $false }

# Distribution guard: no source, symbols or solution files may ship.
$leaks = Get-ChildItem $DistDir -Recurse -File | Where-Object { $_.Extension -in @(".cs", ".pdb", ".sln", ".csproj") }
if ($leaks) { $leaks | ForEach-Object { Write-Host "  $($_.FullName)" -ForegroundColor Red }; throw "dist/ contains source or symbol files." }

Write-Host "`n=================================================================" -ForegroundColor Green
Write-Host " Packages ready in $DistDir (not published)" -ForegroundColor Green
Write-Host "=================================================================" -ForegroundColor Green
$results | Format-Table -Property Platform, Package, Size -AutoSize
