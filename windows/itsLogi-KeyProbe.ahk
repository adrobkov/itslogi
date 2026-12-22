#Requires AutoHotkey v2.0
#SingleInstance Ignore

; Deliberate, temporary keyboard-event diagnostic. No file/network logging.
; Exit via the tray after the test; do not type passwords while it runs.
Persistent()
InstallKeybdHook()
KeyHistory(100)
KeyHistory()
