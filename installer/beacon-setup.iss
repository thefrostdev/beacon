; Beacon Firewall per-user Windows installer.
; Compile with Inno Setup (ISCC.exe):
;   ISCC.exe /DMyAppVersion=0.19.4 /DSourceDir=C:\path\to\stage installer\beacon-setup.iss
;
; MyAppVersion is the release version without a leading v.
; SourceDir is the folder that already contains beacon-core.exe, beacon-app.exe,
; LICENSE.txt, and README.txt.
; OutputDir is optional and defaults to the dist folder next to this script.

#ifndef MyAppVersion
  #define MyAppVersion "0.0.0"
#endif

#ifndef SourceDir
  #define SourceDir "..\stage"
#endif

#ifndef OutputDir
  #define OutputDir "..\dist"
#endif

#define MyAppName "Beacon Firewall"
#define MyAppPublisher "Beacon Firewall"
#define MyAppURL "https://beaconfirewall.com"
#define MyAppSupportEmail "contact@beaconfirewall.com"
#define MyAppExeName "beacon-app.exe"

[Setup]
AppId={{8E4B2C71-9A50-4D3F-B816-7C2E91A04F5D}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppVerName={#MyAppName} {#MyAppVersion}
AppPublisher={#MyAppPublisher}
AppPublisherURL={#MyAppURL}
AppSupportURL={#MyAppURL}
AppUpdatesURL=https://github.com/thefrostdev/beacon/releases
AppContact={#MyAppSupportEmail}
AppCopyright={#MyAppPublisher}
DefaultDirName={localappdata}\Beacon
DefaultGroupName={#MyAppName}
DisableProgramGroupPage=yes
LicenseFile={#SourceDir}\LICENSE.txt
OutputDir={#OutputDir}
OutputBaseFilename=beacon-v{#MyAppVersion}-windows-x86_64-setup
SetupIconFile=beacon.ico
UninstallDisplayIcon={app}\{#MyAppExeName}
UninstallDisplayName={#MyAppName}
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
ChangesEnvironment=yes
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0
VersionInfoCompany={#MyAppPublisher}
VersionInfoProductName={#MyAppName}
VersionInfoCopyright={#MyAppPublisher}

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "Create a Desktop shortcut"; GroupDescription: "Additional shortcuts:"; Flags: checkedonce
Name: "addtopath"; Description: "Add Beacon to the user PATH"; GroupDescription: "Environment:"; Flags: checkedonce

[Files]
Source: "{#SourceDir}\beacon-core.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#SourceDir}\beacon-app.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#SourceDir}\LICENSE.txt"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#SourceDir}\README.txt"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; WorkingDir: "{app}"
Name: "{group}\Uninstall {#MyAppName}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; WorkingDir: "{app}"; Tasks: desktopicon

[Run]
Filename: "{app}\{#MyAppExeName}"; Description: "Launch {#MyAppName}"; Flags: nowait postinstall skipifsilent

[Code]
const
  EnvironmentKey = 'Environment';

function NormalizeDir(const Value: string): string;
begin
  Result := Lowercase(RemoveBackslashUnlessRoot(Trim(Value)));
end;

function PathContainsDir(const PathList, Dir: string): Boolean;
var
  Remaining: string;
  Entry: string;
  Separator: Integer;
begin
  Result := False;
  Remaining := PathList;
  while Remaining <> '' do
  begin
    Separator := Pos(';', Remaining);
    if Separator = 0 then
    begin
      Entry := Remaining;
      Remaining := '';
    end
    else
    begin
      Entry := Copy(Remaining, 1, Separator - 1);
      Remaining := Copy(Remaining, Separator + 1, Length(Remaining));
    end;
    if (Trim(Entry) <> '') and (NormalizeDir(Entry) = NormalizeDir(Dir)) then
    begin
      Result := True;
      Exit;
    end;
  end;
end;

procedure AddDirToUserPath(const Dir: string);
var
  PathValue: string;
begin
  if not RegQueryStringValue(HKCU, EnvironmentKey, 'Path', PathValue) then
    PathValue := '';
  if PathContainsDir(PathValue, Dir) then
    Exit;
  if (PathValue <> '') and (PathValue[Length(PathValue)] <> ';') then
    PathValue := PathValue + ';';
  PathValue := PathValue + Dir;
  if not RegWriteExpandStringValue(HKCU, EnvironmentKey, 'Path', PathValue) then
    RegWriteStringValue(HKCU, EnvironmentKey, 'Path', PathValue);
end;

procedure RemoveDirFromUserPath(const Dir: string);
var
  PathValue: string;
  Remaining: string;
  Entry: string;
  NewPath: string;
  Separator: Integer;
begin
  if not RegQueryStringValue(HKCU, EnvironmentKey, 'Path', PathValue) then
    Exit;
  Remaining := PathValue;
  NewPath := '';
  while Remaining <> '' do
  begin
    Separator := Pos(';', Remaining);
    if Separator = 0 then
    begin
      Entry := Remaining;
      Remaining := '';
    end
    else
    begin
      Entry := Copy(Remaining, 1, Separator - 1);
      Remaining := Copy(Remaining, Separator + 1, Length(Remaining));
    end;
    if (Trim(Entry) <> '') and (NormalizeDir(Entry) <> NormalizeDir(Dir)) then
    begin
      if NewPath <> '' then
        NewPath := NewPath + ';';
      NewPath := NewPath + Entry;
    end;
  end;
  if not RegWriteExpandStringValue(HKCU, EnvironmentKey, 'Path', NewPath) then
    RegWriteStringValue(HKCU, EnvironmentKey, 'Path', NewPath);
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if (CurStep = ssPostInstall) and WizardIsTaskSelected('addtopath') then
    AddDirToUserPath(ExpandConstant('{app}'));
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep = usPostUninstall then
    RemoveDirFromUserPath(ExpandConstant('{app}'));
end;
