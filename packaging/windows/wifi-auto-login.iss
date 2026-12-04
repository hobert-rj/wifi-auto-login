; Inno Setup installer script for Wi-Fi Auto-Login (Windows 10/11 x64).
; For Windows 7/8/8.1, distribute the legacy TUI-only CLI binary instead.

#define MyAppName "Wi-Fi Auto-Login"
#ifndef MyAppVersion
  #define MyAppVersion "1.0.1"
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
Source: "{#CliBin}"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#GuiBin}"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; IconFilename: "{app}\{#MyAppExeName}"
Name: "{group}\{#MyAppName} (Terminal UI)"; Filename: "{app}\{#MyCliExeName}"; Parameters: "--tui"; IconFilename: "{app}\{#MyCliExeName}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; Tasks: desktopicon; IconFilename: "{app}\{#MyAppExeName}"

[Run]
Filename: "{app}\{#MyAppExeName}"; Description: "{cm:LaunchProgram,{#StringChange(MyAppName, '&', '&&')}}"; Flags: nowait postinstall skipifsilent runasoriginaluser
