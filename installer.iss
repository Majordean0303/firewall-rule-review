#ifdef BetaBuild
#define MyAppName "Firewall Rule Review (Local Beta)"
#else
#define MyAppName "Firewall Rule Review"
#endif
#ifndef MyAppVersion
#define MyAppVersion "2.2.0"
#endif
#define MyAppPublisher "Yash Nalawde"
#define MyAppURL "https://github.com/LazyAutomatar/Firewall-Rule-Review"
#define MyAppExeName "FirewallRuleReview.exe"
; Windows file versions must be numeric: a beta passes /DMyAppFileVersion=2.2.0.1 for 2.2.0-beta.1.
#ifndef MyAppFileVersion
#define MyAppFileVersion MyAppVersion + ".0"
#endif
#ifndef MyAppSourceDir
#define MyAppSourceDir "dist\win-x64"
#endif
#ifndef MyAppOutputDir
#define MyAppOutputDir "dist"
#endif

[Setup]
; Unique application identifier (never change: the in-app updater upgrades in place by AppId)
#ifdef BetaBuild
AppId={{7199540D-23B6-4523-9EE2-1A88E55B570C}
#else
AppId={{32081B36-A6FC-40A5-8123-45B084461178}
#endif
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppVerName={#MyAppName} {#MyAppVersion}
AppPublisher={#MyAppPublisher}
AppPublisherURL={#MyAppURL}
AppSupportURL={#MyAppURL}
AppUpdatesURL={#MyAppURL}
#ifdef BetaBuild
DefaultDirName={localappdata}\Programs\FirewallRuleReviewBeta
#else
DefaultDirName={localappdata}\Programs\{#MyAppName}
#endif
DefaultGroupName={#MyAppName}
AllowNoIcons=yes
OutputDir={#MyAppOutputDir}
OutputBaseFilename=FirewallRuleReview_Setup_v{#MyAppVersion}
SetupIconFile=FirewallReview.Desktop\Assets\app.ico
LicenseFile=EULA.txt
Compression=lzma2/ultra64
SolidCompression=yes
WizardStyle=modern
PrivilegesRequired=lowest
DisableProgramGroupPage=yes
UninstallDisplayIcon={app}\{#MyAppExeName}
VersionInfoVersion={#MyAppFileVersion}
VersionInfoCompany={#MyAppPublisher}
VersionInfoDescription={#MyAppName} Setup Wizard
VersionInfoProductName={#MyAppName}

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"

[Files]
Source: "{#MyAppSourceDir}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"
Name: "{group}\Uninstall {#MyAppName}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; Tasks: desktopicon

[Run]
Filename: "{app}\{#MyAppExeName}"; Description: "{cm:LaunchProgram,{#StringChange(MyAppName, '&', '&&')}}"; Flags: nowait postinstall skipifsilent
Filename: "{app}\{#MyAppExeName}"; Flags: nowait; Check: IsRelaunchRequested

[Code]
function IsRelaunchRequested: Boolean;
begin
  Result := Pos('/RELAUNCH', Uppercase(GetCmdTail)) > 0;
end;
