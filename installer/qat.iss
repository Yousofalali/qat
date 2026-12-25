; QAT — per-user Windows installer (Inno Setup 6.3+; compiled with 6.7.4).
;
; Compile from the repository root:
;   ISCC.exe /DAppVersion=1.0.0 installer\qat.iss
; scripts\package-release.ps1 -BuildInstaller calls ISCC with absolute
; /DSourceDir and /DOutputDir overrides after staging dist\qat.
;
; Design notes:
;   * PrivilegesRequired=lowest: installs under %LOCALAPPDATA%\QAT for the current
;     user only. It never asks for elevation and never writes HKLM.
;   * The install directory is added to the per-user PATH (HKCU\Environment) and
;     removed again by the uninstaller. Only this installer's entry is removed.
;   * Start Menu: QAT HUD, QAT CLI, Uninstall QAT. Optional desktop icon.
;   * User state under %USERPROFILE%\.qat is intentionally preserved on uninstall.

#ifndef AppVersion
  #define AppVersion "1.0.0"
#endif
#ifndef SourceDir
  #define SourceDir "..\dist\qat"
#endif
#ifndef OutputDir
  #define OutputDir "..\dist"
#endif

#define AppName "QAT"
#define AppPublisher "QAT Project Contributors"
#define AppURL "https://github.com/Yousofalali/qat"

[Setup]
; Stable application id: keep it unchanged across releases so upgrades work.
AppId={{8F3D9A4C-6B2E-4C71-A0F2-1D7B5E9C3A61}
AppName={#AppName}
AppVersion={#AppVersion}
AppVerName={#AppName} {#AppVersion}
AppPublisher={#AppPublisher}
AppPublisherURL={#AppURL}
AppSupportURL={#AppURL}/issues
AppUpdatesURL={#AppURL}/releases
AppComments=QAT — sovereign autonomous cybernetics OS (per-user install)
DefaultDirName={localappdata}\QAT
DefaultGroupName=QAT
DisableProgramGroupPage=yes
DisableWelcomePage=no
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
; DirectML.dll is a system component on Windows 10 version 1903 (build 18362) and newer.
MinVersion=10.0.18362
OutputDir={#OutputDir}
OutputBaseFilename=qat-v{#AppVersion}-windows-x64-setup
SetupIconFile=..\app\windows\runner\resources\app_icon.ico
UninstallDisplayIcon={app}\qat-hud.exe
UninstallDisplayName={#AppName} {#AppVersion}
LicenseFile=..\LICENSE
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
ChangesEnvironment=yes
CloseApplications=yes
RestartApplications=no
SetupLogging=yes
ShowLanguageDialog=no

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked

[Files]
; Everything staged under dist\qat: qat.exe, qat-hud.exe, qat_core.dll,
; flutter_windows.dll, data\, tools\zword*, LICENSE, NOTICE, CREDITS.md,
; THIRD_PARTY_NOTICES.md, README.md (if present), SHA256SUMS.txt, manifest.json.
Source: "{#SourceDir}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{autoprograms}\QAT\QAT HUD"; Filename: "{app}\qat-hud.exe"; WorkingDir: "{app}"; Comment: "QAT tactical HUD"
; qat.exe with no arguments launches the HUD, so the CLI shortcut opens a console
; whose working directory is the install dir (where qat.exe and tools\ live).
Name: "{autoprograms}\QAT\QAT CLI"; Filename: "{cmd}"; Parameters: "/K qat.exe --help"; WorkingDir: "{app}"; Comment: "Open a QAT command prompt (try: qat doctor)"
Name: "{autoprograms}\QAT\Uninstall QAT"; Filename: "{uninstallexe}"; Comment: "Uninstall QAT (user data in %USERPROFILE%\.qat is kept)"
Name: "{autodesktop}\QAT HUD"; Filename: "{app}\qat-hud.exe"; WorkingDir: "{app}"; Tasks: desktopicon

[Run]
Filename: "{app}\qat-hud.exe"; Description: "{cm:LaunchProgram,QAT HUD}"; Flags: nowait postinstall skipifsilent

[Code]
const
  EnvironmentKey = 'Environment';

{ Normalise a PATH entry for comparison: trim, drop trailing backslashes, lower-case. }
function NormalizeDir(const Dir: string): string;
begin
  Result := LowerCase(Trim(Dir));
  while (Length(Result) > 3) and (Result[Length(Result)] = '\') do
    Delete(Result, Length(Result), 1);
end;

procedure SplitPathList(const Value: string; var Parts: TArrayOfString);
var
  I, Start: Integer;
begin
  SetArrayLength(Parts, 0);
  if Value = '' then
    Exit;
  Start := 1;
  for I := 1 to Length(Value) do
  begin
    if Value[I] = ';' then
    begin
      SetArrayLength(Parts, GetArrayLength(Parts) + 1);
      Parts[GetArrayLength(Parts) - 1] := Copy(Value, Start, I - Start);
      Start := I + 1;
    end;
  end;
  SetArrayLength(Parts, GetArrayLength(Parts) + 1);
  Parts[GetArrayLength(Parts) - 1] := Copy(Value, Start, Length(Value) - Start + 1);
end;

function UserPathContains(const Dir: string): Boolean;
var
  PathValue: string;
  Parts: TArrayOfString;
  I: Integer;
  Want: string;
begin
  Result := False;
  if not RegQueryStringValue(HKCU, EnvironmentKey, 'Path', PathValue) then
    Exit;
  Want := NormalizeDir(Dir);
  SplitPathList(PathValue, Parts);
  for I := 0 to GetArrayLength(Parts) - 1 do
    if NormalizeDir(Parts[I]) = Want then
    begin
      Result := True;
      Exit;
    end;
end;

procedure AddToUserPath(const Dir: string);
var
  PathValue, NewValue, Cleaned: string;
  Parts: TArrayOfString;
  I: Integer;
begin
  if UserPathContains(Dir) then
  begin
    Log('QAT: user PATH already contains ' + Dir);
    Exit;
  end;
  NewValue := '';
  if RegQueryStringValue(HKCU, EnvironmentKey, 'Path', PathValue) then
  begin
    SplitPathList(PathValue, Parts);
    for I := 0 to GetArrayLength(Parts) - 1 do
    begin
      Cleaned := Trim(Parts[I]);
      if Cleaned <> '' then
      begin
        if NewValue <> '' then
          NewValue := NewValue + ';';
        NewValue := NewValue + Cleaned;
      end;
    end;
  end;
  if NewValue <> '' then
    NewValue := NewValue + ';';
  NewValue := NewValue + Dir;
  if RegWriteExpandStringValue(HKCU, EnvironmentKey, 'Path', NewValue) then
    Log('QAT: added to user PATH: ' + Dir)
  else
    Log('QAT: WARNING: could not write HKCU\Environment\Path');
end;

procedure RemoveFromUserPath(const Dir: string);
var
  PathValue, NewValue, Cleaned, Want: string;
  Parts: TArrayOfString;
  I: Integer;
  Removed: Boolean;
begin
  if not RegQueryStringValue(HKCU, EnvironmentKey, 'Path', PathValue) then
    Exit;
  Want := NormalizeDir(Dir);
  SplitPathList(PathValue, Parts);
  NewValue := '';
  Removed := False;
  for I := 0 to GetArrayLength(Parts) - 1 do
  begin
    Cleaned := Trim(Parts[I]);
    if Cleaned = '' then
      Continue;
    if NormalizeDir(Cleaned) = Want then
    begin
      Removed := True;
      Continue;
    end;
    if NewValue <> '' then
      NewValue := NewValue + ';';
    NewValue := NewValue + Cleaned;
  end;
  if not Removed then
    Exit;
  if NewValue = '' then
  begin
    if not RegDeleteValue(HKCU, EnvironmentKey, 'Path') then
      Log('QAT: WARNING: could not delete the now-empty user PATH value');
  end
  else if not RegWriteExpandStringValue(HKCU, EnvironmentKey, 'Path', NewValue) then
    Log('QAT: WARNING: could not rewrite HKCU\Environment\Path during uninstall');
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if CurStep = ssPostInstall then
    AddToUserPath(ExpandConstant('{app}'));
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep = usUninstall then
    RemoveFromUserPath(ExpandConstant('{app}'));
  { Keeping %USERPROFILE%\.qat is intentional: the ledger and signing keys live
    there and must survive an uninstall. Say so after a non-silent uninstall. }
  if (CurUninstallStep = usPostUninstall) and (not UninstallSilent) then
    MsgBox('QAT was uninstalled.'#13#10#13#10 +
      'User data in ' + GetEnv('USERPROFILE') + '\.qat was kept on purpose, including the ledger and signing keys.'#13#10 +
      'Delete that folder yourself if you want it removed.',
      mbInformation, MB_OK);
end;
