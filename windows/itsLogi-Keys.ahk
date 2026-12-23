#Requires AutoHotkey v2.0
#SingleInstance Ignore

; itsLogi keyboard action module. No dependency on Logi Options+ or itsLayout.
; Only explicitly configured keys are registered. No key history or input log.
KeyHistory(0)
Persistent()

global ConfigPath := A_ScriptDir "\keys.local.ini"
global ExamplePath := A_ScriptDir "\keys.example.ini"

if A_Args.Length = 1 && A_Args[1] = "--selftest" {
    try {
        TestParser()
        MsgBox("PASS: configuration parser checks.", "itsLogi Keys")
        ExitApp(0)
    } catch as err {
        MsgBox("FAIL: " err.Message, "itsLogi Keys", "Iconx")
        ExitApp(1)
    }
}

try {
    if !FileExist(ConfigPath) {
        if FileExist(ExamplePath)
            FileCopy(ExamplePath, ConfigPath)
        else
            FileAppend("; itsLogi local key mappings (UTF-8).`n[bindings]`n", ConfigPath, "UTF-8")
    }
    bindings := ParseBindings(FileRead(ConfigPath, "UTF-8"))
    RegisterBindings(bindings)
} catch as err {
    MsgBox("itsLogi Keys could not start.`n" err.Message, "itsLogi Keys", "Iconx")
    ExitApp(1)
}

A_IconTip := "itsLogi Keys (" bindings.Length " bindings)"
A_TrayMenu.Delete()
A_TrayMenu.Add("Edit configuration", EditConfiguration)
A_TrayMenu.Add("Reload configuration", (*) => Reload())
A_TrayMenu.Add("Enable / disable mappings", ToggleMappings)
A_TrayMenu.Add()
A_TrayMenu.Add("Exit", (*) => ExitApp())
A_TrayMenu.Default := "Edit configuration"

if bindings.Length = 0
    MsgBox("No keys are assigned yet.`nEdit keys.local.ini and reload using the itsLogi Keys tray menu.", "itsLogi Keys")

ParseBindings(data) {
    result := []
    seen := Map()
    inBindings := false
    for lineNumber, rawLine in StrSplit(data, "`n", "`r") {
        line := Trim(rawLine)
        if line = "" || SubStr(line, 1, 1) = ";"
            continue
        if SubStr(line, 1, 1) = "[" {
            if StrLower(line) != "[bindings]"
                throw Error("Line " lineNumber ": unknown section.")
            inBindings := true
            continue
        }
        if !inBindings
            throw Error("Line " lineNumber ": add [bindings] before mappings.")

        equals := InStr(line, "=")
        if !equals
            throw Error("Line " lineNumber ": expected key=action|value.")
        keyName := CanonicalKey(Trim(SubStr(line, 1, equals - 1)), lineNumber)
        token := StrLower(keyName)
        if seen.Has(token)
            throw Error("Line " lineNumber ": duplicate binding for " keyName ".")

        ; Split only on the first = and |. Text can contain the rest literally.
        value := SubStr(LTrim(rawLine), InStr(LTrim(rawLine), "=") + 1)
        separator := InStr(value, "|")
        if !separator
            throw Error("Line " lineNumber ": expected action|value.")
        kind := StrLower(Trim(SubStr(value, 1, separator - 1)))
        payload := SubStr(value, separator + 1)
        if !(kind = "run" || kind = "send" || kind = "text" || kind = "tip")
            throw Error("Line " lineNumber ": unsupported action.")
        if Trim(payload) = ""
            throw Error("Line " lineNumber ": action value is empty.")
        if kind != "text"
            payload := Trim(payload)
        seen[token] := true
        result.Push({key: keyName, kind: kind, payload: payload})
    }
    if !inBindings
        throw Error("Missing [bindings] section.")
    return result
}

CanonicalKey(input, lineNumber) {
    ; This first version intentionally supports only the measured special
    ; keys, F1-F12 and the observed OS shortcuts, not arbitrary alphanumeric
    ; standalone keys, wildcards, key-up handlers or itsLayout remappings.
    if !RegExMatch(input, "i)^([\^!+#]*)(F(?:[1-9]|1[0-2])|Launch_App2|Media_Prev|Media_Play_Pause|Media_Next|Volume_Mute|Volume_Down|Volume_Up|Space|s|p)$", &m)
        throw Error("Line " lineNumber ": unsupported key or modifier.")
    modifiers := ""
    for symbol in StrSplit("^!+#") {
        if InStr(m[1], symbol)
            modifiers .= symbol
    }
    if StrLen(modifiers) != StrLen(m[1])
        throw Error("Line " lineNumber ": repeated modifier.")
    base := StrLower(m[2])
    if base = "s" && !(InStr(modifiers, "+") && InStr(modifiers, "#"))
        throw Error("Line " lineNumber ": screenshot requires Win+Shift+S.")
    if base = "space" && modifiers != "^!+#"
        throw Error("Line " lineNumber ": emoji shortcut requires all four modifiers.")
    if base = "p" && !InStr(modifiers, "#")
        throw Error("Line " lineNumber ": project shortcut requires Win+P.")
    return modifiers m[2]
}

RegisterBindings(bindings) {
    registered := []
    try {
        ; Prepare all mappings disabled. No partial config if validation fails.
        for binding in bindings {
            Hotkey(binding.key, ExecuteBinding.Bind(binding), "Off T1 B0")
            registered.Push(binding.key)
        }
        for key in registered
            Hotkey(key, "On")
    } catch as err {
        for key in registered {
            try Hotkey(key, "Off")
            catch
                continue
        }
        throw Error("Hotkey registration failed: " err.Message)
    }
}

ExecuteBinding(binding, *) {
    static busy := false
    if busy
        return
    busy := true
    try {
        switch binding.kind {
            case "run":
                Run(binding.payload)
            case "text", "send":
                ; Prevent our own synthetic output from triggering our mappings.
                wasSuspended := A_IsSuspended
                Suspend(true)
                try {
                    if binding.kind = "text"
                        SendText(binding.payload)
                    else
                        Send(binding.payload)
                } finally {
                    Suspend(wasSuspended)
                }
            case "tip":
                ToolTip(binding.payload)
                SetTimer(ClearTip, -1500)
        }
    } catch as err {
        MsgBox("Action failed for " binding.key ".`n" err.Message, "itsLogi Keys", "Iconx")
    } finally {
        busy := false
    }
}

ClearTip() {
    ToolTip()
}

EditConfiguration(*) {
    global ConfigPath
    Run('notepad.exe "' ConfigPath '"')
}

ToggleMappings(*) {
    Suspend(-1)
    ToolTip(A_IsSuspended ? "itsLogi Keys: mappings disabled" : "itsLogi Keys: mappings enabled")
    SetTimer(ClearTip, -1500)
}

; No input hook registration, config write, or action execution in this test.
TestParser() {
    entries := ParseBindings("[bindings]`n^Launch_App2=tip|test`n+^F1=text|  a=b|c")
    if entries.Length != 2 || entries[2].key != "^+F1" || entries[2].payload != "  a=b|c"
        throw Error("Valid config or literal text preservation failed.")
    if ParseBindings("[bindings]`n; disabled").Length != 0
        throw Error("Empty bindings must be allowed.")
    invalid := [
        "[bindings]`n^+F1=tip|a`n+^f1=tip|b",
        "[bindings]`n^^F1=tip|a",
        "[bindings]`ns=tip|a",
        "[bindings]`nSpace=tip|a",
        "[bindings]`nF1=invalid|a",
        "[bindings]`nF1=run|",
        "F1=tip|a"
    ]
    for item in invalid {
        failed := false
        try ParseBindings(item)
        catch {
            failed := true
        }
        if !failed
            throw Error("Invalid configuration was accepted.")
    }
}
