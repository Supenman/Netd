; Netd Windows 11 x64 Installer (Inno Setup 6)
; Bundles Wintun 0.14.1, Xray-core v26.11.9 (MPL-2.0) & Hysteria2 v2.14.0 (MIT) offline.
; Optional sing-box extension is NOT bundled (on-demand user install via setup-singbox.ps1).
; Supports seamless in-place upgrade without file-in-use restart prompts.

#define MyAppName "Netd"
#define MyAppVersion "1.9.2"
#define MyAppPublisher "Netd Contributors"
#define MyAppURL "https://github.com/Supenman/Netd"
#define ReleaseDir "..\..\target\x86_64-pc-windows-msvc\release"
#define DesktopReleaseDir "..\..\apps\desktop\target\release"
#define DepsDir "..\..\target\release-deps"

[Setup]
AppId={{8F3B845B-2C1B-4C7A-9F22-7B5A7E9D1C02}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
AppPublisherURL={#MyAppURL}
DefaultDirName={autopf}\Netd
DefaultGroupName=Netd
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
PrivilegesRequired=admin
CloseApplications=yes
OutputDir=..\..\target\installer
OutputBaseFilename=Netd-Setup-{#MyAppVersion}-x64
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
SetupIconFile=..\..\apps\desktop\src-tauri\icons\icon.ico
UninstallDisplayIcon={app}\netd-desktop.exe
#ifdef USE_SIGNTOOL
SignTool=netdsign
SignedUninstaller=yes
#endif

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut"; GroupDescription: "Additional icons:"; Flags: unchecked

[Files]
Source: "{#ReleaseDir}\netd.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#ReleaseDir}\netd-cli.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#ReleaseDir}\netd-sysproxy.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#DesktopReleaseDir}\netd-desktop.exe"; DestDir: "{app}"; Flags: ignoreversion skipifsourcedoesntexist
Source: "{#DepsDir}\wintun.dll"; DestDir: "{commonappdata}\Netd"; Flags: ignoreversion skipifsourcedoesntexist
Source: "{#DepsDir}\sidecars\*"; DestDir: "{commonappdata}\Netd\sidecars"; Flags: ignoreversion recursesubdirs createallsubdirs skipifsourcedoesntexist
Source: "{#DepsDir}\wintun.dll"; DestDir: "{app}"; Flags: ignoreversion skipifsourcedoesntexist
Source: "{#DepsDir}\sidecars\*"; DestDir: "{app}\sidecars"; Flags: ignoreversion recursesubdirs createallsubdirs skipifsourcedoesntexist
Source: "..\service\install-service.ps1"; DestDir: "{app}\scripts"; Flags: ignoreversion
Source: "..\service\uninstall-service.ps1"; DestDir: "{app}\scripts"; Flags: ignoreversion
Source: "..\service\apply-config.ps1"; DestDir: "{app}\scripts"; Flags: ignoreversion
Source: "..\service\setup-wintun.ps1"; DestDir: "{app}\scripts"; Flags: ignoreversion
Source: "..\service\setup-xray.ps1"; DestDir: "{app}\scripts"; Flags: ignoreversion
Source: "..\service\setup-singbox.ps1"; DestDir: "{app}\scripts"; Flags: ignoreversion
Source: "..\..\LICENSE"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\THIRD_PARTY_NOTICES.md"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\Netd"; Filename: "{app}\netd-desktop.exe"; AppUserModelID: "dev.netd.desktop"
Name: "{autodesktop}\Netd"; Filename: "{app}\netd-desktop.exe"; Tasks: desktopicon

[Registry]
Root: HKCU; Subkey: "Software\Classes\netd"; ValueType: string; ValueData: "URL:Netd Protocol"; Flags: uninsdeletekey
Root: HKCU; Subkey: "Software\Classes\netd"; ValueType: string; ValueName: "URL Protocol"; ValueData: ""
Root: HKCU; Subkey: "Software\Classes\netd\DefaultIcon"; ValueType: string; ValueData: """{app}\netd-desktop.exe"",0"
Root: HKCU; Subkey: "Software\Classes\netd\shell\open\command"; ValueType: string; ValueData: """{app}\netd-desktop.exe"" --deep-link ""%1"""

[Run]
Filename: "powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -File ""{app}\scripts\install-service.ps1"" -SourceDir ""{app}"" -InstallDir ""{app}"" -StartNow"; Flags: runhidden waituntilterminated; StatusMsg: "Registering NetdService..."
Filename: "{app}\netd-desktop.exe"; Description: "Launch Netd UI"; Flags: nowait postinstall runasoriginaluser skipifsilent skipifdoesntexist
Filename: "{app}\netd-desktop.exe"; Flags: nowait postinstall runasoriginaluser skipifdoesntexist; Check: ShouldRelaunchSilent

[UninstallRun]
Filename: "taskkill.exe"; Parameters: "/F /IM netd-desktop.exe"; Flags: runhidden waituntilterminated; RunOnceId: "StopNetdDesktop"
Filename: "{app}\netd-cli.exe"; Parameters: "stop"; Flags: runhidden waituntilterminated skipifdoesntexist; RunOnceId: "StopNetdTunnel"
Filename: "powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -File ""{app}\scripts\uninstall-service.ps1"" -InstallDir ""{app}"" -KeepInstallDir"; Flags: runhidden waituntilterminated; RunOnceId: "RemoveNetdService"

[UninstallDelete]
Type: files; Name: "{app}\sidecars\*.tmp"

[Code]
procedure RunForUserOrFallback(const Filename, Params: String);
var
  ResultCode: Integer;
begin
  if not ExecAsOriginalUser(Filename, Params, '', SW_HIDE, ewWaitUntilTerminated, ResultCode) then
    Exec(Filename, Params, '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
end;

function ShouldRelaunchSilent: Boolean;
begin
  Result := WizardSilent and (Pos('/RELAUNCH', Uppercase(GetCmdTail)) > 0);
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  ResultCode: Integer;
  CliPath: String;
  SysProxyPath: String;
begin
  Result := '';
  SysProxyPath := ExpandConstant('{app}\netd-sysproxy.exe');
  if FileExists(SysProxyPath) then
    RunForUserOrFallback(SysProxyPath, 'disable');
  Exec('taskkill.exe', '/F /IM netd-desktop.exe', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  CliPath := ExpandConstant('{app}\netd-cli.exe');
  if FileExists(CliPath) then
    Exec(CliPath, 'stop', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Exec('powershell.exe', '-NoProfile -Command "if (Get-Service NetdService -ErrorAction SilentlyContinue) { Stop-Service NetdService -Force -ErrorAction SilentlyContinue; (Get-Service NetdService).WaitForStatus(''Stopped'', [TimeSpan]::FromSeconds(15)) }"', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Exec('taskkill.exe', '/F /IM netd.exe', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  ResultCode: Integer;
  SysProxyPath: String;
begin
  if CurUninstallStep = usUninstall then
  begin
    Exec('taskkill.exe', '/F /IM netd-desktop.exe', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
    SysProxyPath := ExpandConstant('{app}\netd-sysproxy.exe');
    { Inno Setup forbids ExecAsOriginalUser inside unins000.exe; call Exec directly during uninstall. }
    if FileExists(SysProxyPath) then
    begin
      Exec(SysProxyPath, 'disable', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
      Exec(SysProxyPath, 'uwp restore', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
    end;
    Exec('reg.exe', 'delete "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v NetdDesktop /f', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
    Exec('reg.exe', 'delete "HKCU\Software\Classes\netd" /f', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
    Exec('reg.exe', 'delete "HKCU\Software\Classes\clash" /f', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
    Exec('reg.exe', 'delete "HKCR\netd" /f', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  end;
end;
