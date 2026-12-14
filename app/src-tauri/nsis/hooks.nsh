; Easy-Proxy custom NSIS installer/uninstaller hooks for Tauri v2.
;
; Included by Tauri's generated installer.nsi via `bundle.windows.nsis.installerHooks`.
; Macro bodies expand inside `Section Install` / `Section Uninstall`, after
; PRODUCTNAME, MAINBINARYNAME, UpdateMode, PassiveMode, and DeleteAppDataCheckboxState
; are defined.

!macro NSIS_HOOK_PREINSTALL
  ; During an in-place upgrade/reinstall, stop any running Easy-Proxy instance and unload
  ; the WinDivert kernel driver so WinDivert64.sys and Easy-Proxy.exe are not file-locked.
  ${If} ${FileExists} "$INSTDIR\${MAINBINARYNAME}.exe"
    DetailPrint "Stopping existing ${PRODUCTNAME} instance and WinDivert driver..."
    nsExec::ExecToLog '"$SYSDIR\taskkill.exe" /F /IM "${MAINBINARYNAME}.exe"'
    Pop $0
    Sleep 500
    nsExec::ExecToLog '"$SYSDIR\sc.exe" stop WinDivert'
    Pop $0
    Sleep 500
  ${EndIf}
!macroend

!macro NSIS_HOOK_POSTINSTALL
  ; Create one static, program-scoped Windows Defender Firewall inbound TCP allow rule
  ; for Easy-Proxy's local relay (deleting any prior rule first so upgrades are idempotent).
  DetailPrint "Configuring Windows Defender Firewall rule for ${PRODUCTNAME}..."
  nsExec::ExecToLog '"$SYSDIR\netsh.exe" advfirewall firewall delete rule name="Easy-Proxy Local Relay"'
  Pop $0
  nsExec::ExecToLog '"$SYSDIR\netsh.exe" advfirewall firewall delete rule name="AppRoute Local Relay"'
  Pop $0
  nsExec::ExecToLog '"$SYSDIR\netsh.exe" advfirewall firewall add rule name="Easy-Proxy Local Relay" dir=in action=allow protocol=TCP program="$INSTDIR\${MAINBINARYNAME}.exe" profile=any enable=yes'
  Pop $0
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  ; Stop Easy-Proxy and the WinDivert driver service cleanly so WinDivert64.sys is not
  ; locked when the uninstaller deletes files in $INSTDIR.
  DetailPrint "Stopping ${PRODUCTNAME} and WinDivert driver..."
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
