; NetSec Host installer: current user only (no admin), Chrome + Edge.
; Build: makensis netsec-host-setup.nsi  -> NetSecHost-Setup.exe
Unicode true
!include MUI2.nsh
!include nsDialogs.nsh
!include LogicLib.nsh

Name "NetSec Host"
OutFile "NetSecHost-Setup.exe"
RequestExecutionLevel user
InstallDir "$LOCALAPPDATA\NetSecHost"
VIProductVersion "1.0.1.0"
VIAddVersionKey "ProductName" "NetSec Host"
VIAddVersionKey "FileDescription" "NetSec Inspector local helper (optional)"
VIAddVersionKey "FileVersion" "1.0.1"
VIAddVersionKey "LegalCopyright" "NetSec Inspector"

; same shield icon as the extension (icons/icon.svg)
!define MUI_ICON "netsec.ico"
!define MUI_UNICON "netsec.ico"
!define UNINST "Software\Microsoft\Windows\CurrentVersion\Uninstall\NetSecHost"
!define MUI_LICENSEPAGE_CHECKBOX
!insertmacro MUI_PAGE_LICENSE "README-TH.txt"
Page custom IdPage IdLeave
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "Thai"

Var IdBox
Var Ids

Function IdPage
  !insertmacro MUI_HEADER_TEXT "Extension ID" "ใส่ Extension ID ของ NetSec Inspector"
  nsDialogs::Create 1018
  Pop $0
  ${NSD_CreateLabel} 0 0 100% 48u "ปกติเว้นว่างไว้ได้เลย โปรแกรมจะค้นหา NetSec Inspector ใน Chrome และ Edge ของคุณให้เอง$\r$\n(ติดตั้ง extension ก่อนรันตัวติดตั้งนี้)$\r$\nถ้าค้นไม่เจอ ให้คัดลอก Extension ID จากหน้า $\"ติดตั้ง / เงื่อนไขการใช้$\" มาวาง"
  Pop $0
  ${NSD_CreateText} 0 40u 100% 12u "$Ids"
  Pop $IdBox
  nsDialogs::Show
FunctionEnd

Function IdLeave
  ${NSD_GetText} $IdBox $Ids
FunctionEnd

Section "Install"
  ; install.ps1 validates the IDs, copies the host to $INSTDIR, writes the manifest and HKCU keys
  InitPluginsDir
  SetOutPath "$PLUGINSDIR\src"
  File netsec-host.ps1
  File netsec-host.bat
  File install.ps1
  nsExec::ExecToLog 'powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "$PLUGINSDIR\src\install.ps1" -ExtensionIds "$Ids"'
  Pop $0
  ${If} $0 == 2
    MessageBox MB_ICONSTOP "ไม่พบ NetSec Inspector ใน Chrome / Edge กรุณาติดตั้ง extension ก่อน แล้วรันตัวติดตั้งนี้ใหม่ (หรือวาง Extension ID ในหน้าที่ 2)"
    Abort
  ${ElseIf} $0 != 0
    MessageBox MB_ICONSTOP "ติดตั้งไม่สำเร็จ (PowerShell ถูกปิดใช้งานหรือผิดพลาด) รหัส $0 ดูรายละเอียดในหน้าต่างนี้"
    Abort
  ${EndIf}
  SetOutPath "$INSTDIR"
  File README-TH.txt
  File netsec.ico
  WriteUninstaller "$INSTDIR\uninstall.exe"
  WriteRegStr HKCU "${UNINST}" "DisplayName" "NetSec Host (NetSec Inspector)"
  WriteRegStr HKCU "${UNINST}" "DisplayIcon" "$INSTDIR\netsec.ico"
  WriteRegStr HKCU "${UNINST}" "DisplayVersion" "1.0.1"
  WriteRegStr HKCU "${UNINST}" "Publisher" "NetSec Inspector"
  WriteRegStr HKCU "${UNINST}" "UninstallString" '"$INSTDIR\uninstall.exe"'
  WriteRegStr HKCU "${UNINST}" "InstallLocation" "$INSTDIR"
  WriteRegDWORD HKCU "${UNINST}" "NoModify" 1
  WriteRegDWORD HKCU "${UNINST}" "NoRepair" 1
  SetDetailsPrint both
  DetailPrint "ติดตั้งเสร็จ ปิดแล้วเปิด Chrome / Edge ใหม่"
SectionEnd

Section "Uninstall"
  DeleteRegKey HKCU "Software\Google\Chrome\NativeMessagingHosts\com.netsec.host"
  DeleteRegKey HKCU "Software\Microsoft\Edge\NativeMessagingHosts\com.netsec.host"
  DeleteRegKey HKCU "${UNINST}"
  RMDir /r "$INSTDIR"
SectionEnd
