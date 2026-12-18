; Inno Setup installer script for Wi-Fi Auto-Login (Windows 10/11 x64).
; For Windows 7/8/8.1, distribute the legacy TUI-only CLI binary instead.

#define MyAppName "Wi-Fi Auto-Login"
#ifndef MyAppVersion
  #define MyAppVersion "1.0.4"
#endif
#define MyAppExeName "wifi-auto-login-gui.exe"
#define MyCliExeName "wifi-auto-login.exe"

[Setup]
AppId={{7B6F5C41-2C4B-4F7C-8D4A-6F2E9B7F2D10}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
DefaultDirName={autopf}\WiFi Auto Login
DefaultGroupName={#MyAppName}
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0
PrivilegesRequired=admin
OutputDir=..\..\dist\windows
OutputBaseFilename=wifi-auto-login-setup-{#MyAppVersion}-x64
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
SetupIconFile=wifi-auto-login.ico
UninstallDisplayIcon={app}\{#MyAppExeName}

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked

#ifndef CliBin
  #define CliBin "..\..\target\release\wifi-auto-login.exe"
#endif
#ifndef GuiBin
  #define GuiBin "..\..\crates\gui\target\release\wifi-auto-login-gui.exe"
#endif

[Files]
Source: "{#CliBin}"; DestDir: "{app}"; Flags: ignoreversion restartreplace
Source: "{#GuiBin}"; DestDir: "{app}"; Flags: ignoreversion restartreplace

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; IconFilename: "{app}\{#MyAppExeName}"
Name: "{group}\{#MyAppName} (Terminal UI)"; Filename: "{app}\{#MyCliExeName}"; Parameters: "--tui"; IconFilename: "{app}\{#MyCliExeName}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; Tasks: desktopicon; IconFilename: "{app}\{#MyAppExeName}"

[Run]
Filename: "{app}\{#MyCliExeName}"; Parameters: "--daemon-start-user"; Flags: nowait runhidden runasoriginaluser; Check: UserDaemonWasConfigured
Filename: "{app}\{#MyAppExeName}"; Description: "{cm:LaunchProgram,{#StringChange(MyAppName, '&', '&&')}}"; Flags: nowait postinstall skipifsilent runasoriginaluser

[UninstallRun]
; runasoriginaluser is only valid in [Run]; ISCC rejects it here and the
; whole Release build fails. These entries run elevated.
Filename: "{app}\{#MyCliExeName}"; Parameters: "--daemon-stop-system"; Flags: runhidden waituntilterminated skipifdoesntexist; RunOnceId: "StopSystemDaemon"
Filename: "{app}\{#MyCliExeName}"; Parameters: "--daemon-stop-user"; Flags: runhidden waituntilterminated skipifdoesntexist; RunOnceId: "StopUserDaemon"

[Code]
var
  SystemTaskExisted: Boolean;
  UserDaemonConfigured: Boolean;

function SystemTaskExists(): Boolean;
var
  ResultCode: Integer;
begin
  ResultCode := -1;
  Result := Exec(ExpandConstant('{sys}\schtasks.exe'), '/Query /TN HotspotAutoLogin', '', SW_HIDE, ewWaitUntilTerminated, ResultCode)
    and (ResultCode = 0);
end;

function UserDaemonWasConfigured(): Boolean;
begin
  Result := UserDaemonConfigured;
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  ResultCode: Integer;
  RunValue: String;
begin
  // Remember which background services were active. The system task is
  // deleted/recreated by the app, and the user daemon is registered in HKCU.
  SystemTaskExisted := SystemTaskExists();
  UserDaemonConfigured := RegQueryStringValue(HKCU,
    'Software\Microsoft\Windows\CurrentVersion\Run', 'HotspotAutoLoginUser', RunValue);

  // A running SYSTEM daemon (or an open GUI) keeps the executables locked.
  // Stop them before Inno replaces the binaries, otherwise setup fails with
  // "Access denied" (error 5).
  Exec(ExpandConstant('{sys}\schtasks.exe'), '/End /TN HotspotAutoLogin', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Sleep(1500);
  Exec(ExpandConstant('{sys}\taskkill.exe'), '/IM wifi-auto-login.exe /F', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Exec(ExpandConstant('{sys}\taskkill.exe'), '/IM wifi-auto-login-gui.exe /F', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Sleep(500);

  // Remove liveness markers left by the killed daemons so the new binaries
  // are not mistaken for already-running instances.
  DeleteFile(ExpandConstant('{commonappdata}\HotspotLoginLogs\daemon.heartbeat'));
  DeleteFile(ExpandConstant('{localappdata}\HotspotLogin\daemon.heartbeat'));
  Result := '';
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  ResultCode: Integer;
begin
  if CurStep = ssPostInstall then
  begin
    // Restart a pre-existing boot task against the newly installed binary.
    if SystemTaskExisted then
      Exec(ExpandConstant('{sys}\schtasks.exe'), '/Run /TN HotspotAutoLogin', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  end;
end;
