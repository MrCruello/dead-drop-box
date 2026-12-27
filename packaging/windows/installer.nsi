; Per-user installer. Expects /DVERSION, /DAPPDIR (staged files) and /DOUTFILE.
Unicode true
!include MUI2.nsh
!include LogicLib.nsh
!define UNINSTALL "Software\Microsoft\Windows\CurrentVersion\Uninstall\DeadDrop"

Name "Dead drop"
OutFile "${OUTFILE}"
RequestExecutionLevel user
InstallDir "$LOCALAPPDATA\Programs\DeadDrop"
InstallDirRegKey HKCU "Software\DeadDrop" "InstallDir"
SetCompressor /SOLID lzma
VIProductVersion "${VERSION}.0"
VIAddVersionKey "ProductName" "Dead drop"
VIAddVersionKey "FileDescription" "Dead drop setup"
VIAddVersionKey "FileVersion" "${VERSION}"
VIAddVersionKey "LegalCopyright" "Dead drop contributors"

!define MUI_ICON "icon.ico"
!define MUI_UNICON "icon.ico"
!define MUI_FINISHPAGE_RUN "$INSTDIR\DeadDrop.exe"
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_COMPONENTS
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "English"

; Stops the server, then waits until the program files are no longer in use.
!macro CloseApp prefix
Function ${prefix}CloseApp
  ${If} ${FileExists} "$INSTDIR\runtime\bin\javaw.exe"
    DetailPrint "Stopping the drop box"
    nsExec::ExecToLog '"$INSTDIR\deaddrop-cli.exe" stop'
    Pop $0
    retry:
    ClearErrors
    FileOpen $1 "$INSTDIR\runtime\bin\javaw.exe" a
    ${If} ${Errors}
      MessageBox MB_RETRYCANCEL|MB_ICONEXCLAMATION "Dead drop is still open. Quit it, then choose Retry." /SD IDCANCEL IDRETRY retry
      SetErrorLevel 2
      Abort "Dead drop is still open."
    ${EndIf}
    FileClose $1
  ${EndIf}
FunctionEnd
!macroend
!insertmacro CloseApp ""
!insertmacro CloseApp "un."

Section "Install"
  Call CloseApp
  ; Only our own subfolders are replaced, never the whole chosen folder.
  RMDir /r "$INSTDIR\runtime"
  RMDir /r "$INSTDIR\lib"
  SetOutPath "$INSTDIR"
  File /r "${APPDIR}/*"
  WriteUninstaller "$INSTDIR\uninstall.exe"
  CreateShortcut "$SMPROGRAMS\Dead drop.lnk" "$INSTDIR\DeadDrop.exe"
  WriteRegStr HKCU "Software\DeadDrop" "InstallDir" "$INSTDIR"
  WriteRegStr HKCU "${UNINSTALL}" "DisplayName" "Dead drop"
  WriteRegStr HKCU "${UNINSTALL}" "DisplayVersion" "${VERSION}"
  WriteRegStr HKCU "${UNINSTALL}" "DisplayIcon" "$INSTDIR\DeadDrop.exe"
  WriteRegStr HKCU "${UNINSTALL}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKCU "${UNINSTALL}" "UninstallString" '"$INSTDIR\uninstall.exe"'
  WriteRegStr HKCU "${UNINSTALL}" "QuietUninstallString" '"$INSTDIR\uninstall.exe" /S'
  WriteRegDWORD HKCU "${UNINSTALL}" "NoModify" 1
  WriteRegDWORD HKCU "${UNINSTALL}" "NoRepair" 1
SectionEnd

Section "un.Dead drop" UnApp
  SectionIn RO
  Call un.CloseApp
  nsExec::ExecToLog '"$INSTDIR\deaddrop-cli.exe" autostart off'
  Pop $0
  ${If} $0 != 0
    MessageBox MB_OK|MB_ICONEXCLAMATION "Automatic start could not be turned off. Remove the task named DeadDrop in Windows Task Scheduler." /SD IDOK
  ${EndIf}
  RMDir /r "$INSTDIR\runtime"
  RMDir /r "$INSTDIR\lib"
  Delete "$INSTDIR\DeadDrop.exe"
  Delete "$INSTDIR\deaddrop-cli.exe"
  Delete "$INSTDIR\README.txt"
  Delete "$INSTDIR\LICENSES.txt"
  Delete "$INSTDIR\uninstall.exe"
  RMDir "$INSTDIR"
  Delete "$SMPROGRAMS\Dead drop.lnk"
  DeleteRegKey HKCU "${UNINSTALL}"
  DeleteRegKey HKCU "Software\DeadDrop"
SectionEnd

Section /o "un.Delete my keys and settings" UnData
  RMDir /r "$LOCALAPPDATA\DeadDrop\keys"
  RMDir /r "$LOCALAPPDATA\DeadDrop\tmp"
  Delete "$LOCALAPPDATA\DeadDrop\*.*"
  RMDir "$LOCALAPPDATA\DeadDrop"
SectionEnd

!insertmacro MUI_UNFUNCTION_DESCRIPTION_BEGIN
  !insertmacro MUI_DESCRIPTION_TEXT ${UnApp} "Removes the program. Received files are kept."
  !insertmacro MUI_DESCRIPTION_TEXT ${UnData} "Permanently deletes the private keys. Files encrypted to them can never be opened again."
!insertmacro MUI_UNFUNCTION_DESCRIPTION_END
