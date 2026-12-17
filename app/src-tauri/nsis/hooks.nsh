; Easy-Proxy custom NSIS installer/uninstaller hooks for Tauri v2.
;
; Included by Tauri's generated installer.nsi via `bundle.windows.nsis.installerHooks`.
; Macro bodies expand inside `Section Install` / `Section Uninstall`, after
; PRODUCTNAME, MAINBINARYNAME, UpdateMode, PassiveMode, and DeleteAppDataCheckboxState
; are defined.

!macro NSIS_HOOK_PREINSTALL
  ; During an in-place upgrade/reinstall, stop EasyProxyService, any running Easy-Proxy
  ; binaries, and unload the WinDivert kernel driver so binaries are not file-locked.
  ${If} ${FileExists} "$INSTDIR\${MAINBINARYNAME}.exe"
  ${OrIf} ${FileExists} "$INSTDIR\easy-proxy-service.exe"
    DetailPrint "Stopping existing ${PRODUCTNAME} service, instances, and WinDivert driver..."
    nsExec::ExecToLog '"$SYSDIR\sc.exe" stop EasyProxyService'
    Pop $0
    Sleep 1000
    nsExec::ExecToLog '"$SYSDIR\taskkill.exe" /F /IM "easy-proxy-service.exe"'
    Pop $0
    nsExec::ExecToLog '"$SYSDIR\taskkill.exe" /F /IM "${MAINBINARYNAME}.exe"'
    Pop $0
    Sleep 1000
    nsExec::ExecToLog '"$SYSDIR\sc.exe" stop WinDivert'
    Pop $0
    Sleep 1000
  ${EndIf}
!macroend

!macro NSIS_HOOK_POSTINSTALL
  ; Create one static, program-scoped Windows Defender Firewall inbound TCP allow rule
  ; for Easy-Proxy's privileged relay service (deleting any prior rule first so upgrades are idempotent).
  DetailPrint "Configuring Windows Defender Firewall rule for ${PRODUCTNAME}..."
  nsExec::ExecToLog '"$SYSDIR\netsh.exe" advfirewall firewall delete rule name="Easy-Proxy Local Relay"'
  Pop $0
  nsExec::ExecToLog '"$SYSDIR\netsh.exe" advfirewall firewall delete rule name="AppRoute Local Relay"'
  Pop $0
  nsExec::ExecToLog '"$SYSDIR\netsh.exe" advfirewall firewall add rule name="Easy-Proxy Local Relay" dir=in action=allow protocol=TCP program="$INSTDIR\easy-proxy-service.exe" profile=any enable=yes'
  Pop $0

  ; Resolve the installing desktop user's SID (ignoring LocalSystem S-1-5-18 if deployed under SYSTEM)
  ; and store it in HKLM\Software\Easy-Proxy\AllowedUserSid so the service restricts pipe DACL.
  ; During an in-place /UPDATE, preserve any previously saved AllowedUserSid if no interactive
  ; desktop session is detected at the moment of the silent upgrade.
  SetRegView 64
  ${If} $UpdateMode <> 1
    DeleteRegValue HKLM "Software\Easy-Proxy" "AllowedUserSid"
  ${EndIf}
  nsExec::ExecToStack '"$SYSDIR\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "$$sys=(New-Object System.Security.Principal.SecurityIdentifier([System.Security.Principal.WellKnownSidType]::LocalSystemSid,$$null)).Value; $$sid=$$null; try { $$cs=Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop; if ($$cs.UserName) { $$sid=(New-Object System.Security.Principal.NTAccount($$cs.UserName)).Translate([System.Security.Principal.SecurityIdentifier]).Value } } catch {}; if (-not $$sid -or $$sid -eq $$sys) { $$cur=[System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value; if ($$cur -and $$cur -ne $$sys) { $$sid=$$cur } else { $$sid=$$null } }; if ($$sid -and $$sid -ne $$sys) { [Console]::Write($$sid) }"'
  Pop $0
  Pop $1
  ${If} $0 = 0
    StrCpy $2 $1 4
    ${If} $2 == "S-1-"
      WriteRegStr HKLM "Software\Easy-Proxy" "AllowedUserSid" "$1"
    ${EndIf}
  ${EndIf}

  ; Register (or update in-place on upgrade) and start the EasyProxyService Windows Service.
  ; Inside NSIS single quotes, `\"` emits literal backslash+quote so sc.exe parses binPath=
  ; as one quoted command line: `"C:\Program Files\Easy-Proxy\easy-proxy-service.exe" --service`.
  DetailPrint "Registering and starting EasyProxyService..."
  nsExec::ExecToLog '"$SYSDIR\sc.exe" query EasyProxyService'
  Pop $0
  ${If} $0 = 0
    nsExec::ExecToLog '"$SYSDIR\sc.exe" config EasyProxyService binPath= "\"$INSTDIR\easy-proxy-service.exe\" --service" start= auto DisplayName= "Easy-Proxy Service"'
    Pop $0
  ${Else}
    nsExec::ExecToLog '"$SYSDIR\sc.exe" create EasyProxyService binPath= "\"$INSTDIR\easy-proxy-service.exe\" --service" start= auto DisplayName= "Easy-Proxy Service"'
    Pop $0
  ${EndIf}
  nsExec::ExecToLog '"$SYSDIR\sc.exe" description EasyProxyService "Per-application outbound TCP proxy router service for Easy-Proxy."'
  Pop $0
  nsExec::ExecToLog '"$SYSDIR\sc.exe" failure EasyProxyService reset= 86400 actions= restart/5000/restart/5000/restart/10000'
  Pop $0
  nsExec::ExecToLog '"$SYSDIR\sc.exe" start EasyProxyService'
  Pop $0
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  ; Stop EasyProxyService, terminate any lingering processes, and stop WinDivert so all files
  ; in $INSTDIR can be replaced or deleted cleanly. Only delete the SCM service registration
  ; and HKLM configuration on a real uninstall (not an in-place /UPDATE).
  DetailPrint "Stopping ${PRODUCTNAME} service and WinDivert driver..."
  nsExec::ExecToLog '"$SYSDIR\sc.exe" stop EasyProxyService'
  Pop $0
  Sleep 1000
  ${If} $UpdateMode <> 1
    nsExec::ExecToLog '"$SYSDIR\sc.exe" delete EasyProxyService'
    Pop $0
    SetRegView 64
    DeleteRegKey HKLM "Software\Easy-Proxy"
  ${EndIf}
  nsExec::ExecToLog '"$SYSDIR\taskkill.exe" /F /IM "easy-proxy-service.exe"'
  Pop $0
  nsExec::ExecToLog '"$SYSDIR\taskkill.exe" /F /IM "${MAINBINARYNAME}.exe"'
  Pop $0
  Sleep 500
  nsExec::ExecToLog '"$SYSDIR\sc.exe" stop WinDivert'
  Pop $0
  Sleep 500

  ; Remove the static Windows Defender Firewall rule added by the installer.
  DetailPrint "Removing Windows Defender Firewall rule..."
  nsExec::ExecToLog '"$SYSDIR\netsh.exe" advfirewall firewall delete rule name="Easy-Proxy Local Relay"'
  Pop $0
  nsExec::ExecToLog '"$SYSDIR\netsh.exe" advfirewall firewall delete rule name="AppRoute Local Relay"'
  Pop $0

  ; On real uninstall (not an in-place /UPDATE), remove the elevated logon Scheduled Task.
  ${If} $UpdateMode <> 1
    DetailPrint "Removing ${PRODUCTNAME} autostart Scheduled Task..."
    nsExec::ExecToLog '"$SYSDIR\schtasks.exe" /Delete /TN "Easy-Proxy" /F'
    Pop $0
    nsExec::ExecToLog '"$SYSDIR\schtasks.exe" /Delete /TN "AppRoute" /F'
    Pop $0
  ${EndIf}
!macroend

!macro NSIS_HOOK_POSTUNINSTALL
  !define _EASYPROXY_HOOK_UID ${__LINE__}
  ${If} $UpdateMode <> 1
    ; perMachine installers leave SetShellVarContext at `all` (C:\ProgramData) unless
    ; switched back to `current` (%APPDATA% / %LOCALAPPDATA% for the user).
    SetShellVarContext current

    ${If} $DeleteAppDataCheckboxState = 1
      RMDir /r "$APPDATA\Easy-Proxy"
      RMDir /r "$LOCALAPPDATA\Easy-Proxy"
    ${Else}
      IfSilent easyproxy_keep_appdata_${_EASYPROXY_HOOK_UID}
      ${If} $PassiveMode <> 1
        ${If} ${FileExists} "$APPDATA\Easy-Proxy\*.*"
        ${OrIf} ${FileExists} "$LOCALAPPDATA\Easy-Proxy\*.*"
          MessageBox MB_YESNO|MB_ICONQUESTION|MB_DEFBUTTON2 "Do you also want to delete ${PRODUCTNAME} user configuration and logs in $\"$APPDATA\Easy-Proxy$\"?$\r$\n$\r$\nChoose No to keep your settings and logs." IDYES 0 IDNO easyproxy_keep_appdata_${_EASYPROXY_HOOK_UID}
          RMDir /r "$APPDATA\Easy-Proxy"
          RMDir /r "$LOCALAPPDATA\Easy-Proxy"
        ${EndIf}
      ${EndIf}
      easyproxy_keep_appdata_${_EASYPROXY_HOOK_UID}:
    ${EndIf}

    SetShellVarContext all
  ${EndIf}
  !undef _EASYPROXY_HOOK_UID
!macroend
