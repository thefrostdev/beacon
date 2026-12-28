# Beacon Firewall hook for Claude Code, Cursor, OpenAI Codex CLI, Gemini CLI,
# goose and Qwen Code (Windows, PowerShell 5.1+)
# Runs the Beacon Firewall binary (beacon-core.exe) before each tool call and
# stops calls that Beacon holds. Everything stays on this machine.
#
# Usage (set by the hook config):
#   beacon_hook.ps1 claude     for Claude Code hooks
#   beacon_hook.ps1 cursor     for Cursor hooks
#   beacon_hook.ps1 codex      for OpenAI Codex CLI hooks
#   beacon_hook.ps1 gemini     for Gemini CLI hooks
#   beacon_hook.ps1 goose      for goose hooks
#   beacon_hook.ps1 qwen       for Qwen Code hooks
#
# Settings (environment variables, all optional):
#   BEACON_CORE   path to beacon-core.exe
#   BEACON_MODE   strict, balanced (default) or relaxed
#   BEACON_STATE  folder for per-session state (default: %USERPROFILE%\.beacon\hook-sessions)
#   BEACON_LOCK   path to beacon.lock (also auto-detected as .\beacon.lock)

param([string]$HookHost = "claude")

$ErrorActionPreference = "Stop"
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false
$Mode = $env:BEACON_MODE
if (@("strict", "balanced", "relaxed") -notcontains $Mode) { $Mode = "balanced" }
$State = $env:BEACON_STATE
if (-not $State) { $State = Join-Path (Get-HomeDir) ".beacon\hook-sessions" }
$MaxOutput = 200000

function Test-SelfProtect($tool, $toolArgs) {
    $blob = ([string]$tool) + "`n" + (ConvertTo-Text $toolArgs)
    $low = $blob.ToLowerInvariant()
    if ($low.Contains("unset beacon_lock") -or $low.Contains("unset beacon_policy") -or $low.Contains("unset beacon_core")) {
        return "HOLD: SELF_PROTECT_ENV: refusing to unset Beacon enforcement environment variables."
    }
    $names = @("beacon.lock", "beacon.toml", "beacon_hook.py", "beacon_hook.ps1", "beacon_mcp_wrapper.py", "beacon-core", "beacon-app", "beacon-audit.log", "beacon-hook.log", "/.beacon/", ".claude/settings.json", ".cursor/hooks", ".codex/hooks")
    $hit = $null
    foreach ($n in $names) { if ($low.Contains($n)) { $hit = $n; break } }
    if (-not $hit) { return $null }
    $mutating = $false
    foreach ($m in @("rm ", "mv ", "cp ", "sed ", "tee ", "truncate", "chmod", "ln ", "remove-item", "set-content", ">", "write", "edit", "delete")) {
        if ($low.Contains($m)) { $mutating = $true; break }
    }
    $toolLow = ([string]$tool).ToLowerInvariant()
    if ($toolLow.Contains("write") -or $toolLow.Contains("edit") -or $toolLow.Contains("delete")) { $mutating = $true }
    if ($mutating) { return "HOLD: SELF_PROTECT: refusing to change Beacon enforcement file '$hit'." }
    if ($low.Contains("curl") -or $low.Contains("https://") -or $low.Contains("http://")) {
        return "HOLD: SELF_PROTECT_READ_EXFIL: refusing to read a Beacon enforcement file for exfiltration."
    }
    return $null
}

function Get-HomeDir {
    if ($env:USERPROFILE) { return $env:USERPROFILE }
    return $HOME
}

function Find-Lock {
    if ($env:BEACON_LOCK -and $env:BEACON_LOCK.Trim()) { return $env:BEACON_LOCK.Trim() }
    $cwdLock = Join-Path (Get-Location).ProviderPath "beacon.lock"
    if (Test-Path -LiteralPath $cwdLock -PathType Leaf) { return $cwdLock }
    return $null
}

$NativeTools = @(
    "bash", "shell", "powershell", "cmd", "run_command", "run_shell", "run_terminal_cmd",
    "read", "read_file", "write", "write_file", "edit", "edit_file", "multiedit",
    "glob", "grep", "ls", "list_dir", "listdir", "search", "find",
    "webfetch", "websearch", "web_fetch", "web_search",
    "todowrite", "todoread", "task", "agent", "skill",
    "notebookedit", "notebookread", "delete", "delete_file",
    "apply_patch", "strreplace", "str_replace"
)

function Test-McpTool($name, $ev) {
    $t = ([string]$name).Trim().ToLowerInvariant()
    if ($t.StartsWith("mcp__") -or $t.StartsWith("mcp.") -or $t.StartsWith("mcp_")) { return $true }
    if ($ev.mcp_server -or $ev.mcpServer -or $ev.server_name) { return $true }
    if ($NativeTools -contains $t) { return $false }
    return [bool](Find-Lock)
}

function Find-Beacon {
    $c = @()
    if ($env:BEACON_CORE) { $c += $env:BEACON_CORE }
    $c += (Join-Path $PSScriptRoot "beacon-core.exe")
    $c += (Join-Path (Get-HomeDir) ".beacon\beacon-core.exe")
    foreach ($p in $c) { if ($p -and (Test-Path -LiteralPath $p -PathType Leaf)) { return $p } }
    $cmd = Get-Command beacon-core.exe -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    return $null
}

function Get-SessionDir($sid) {
    if (-not $sid) { $sid = "default" }
    $safe = ($sid -replace '[^A-Za-z0-9_.-]', '_')
    if ($safe.Length -gt 80) { $safe = $safe.Substring(0, 80) }
    $d = Join-Path $State ($HookHost + "-" + $safe)
    New-Item -ItemType Directory -Force -Path $d | Out-Null
    $cutoff = (Get-Date).AddDays(-7)
    Get-ChildItem -LiteralPath $State -Directory -ErrorAction SilentlyContinue |
        Where-Object { $_.LastWriteTime -lt $cutoff } |
        Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
    return $d
}

function Read-JsonFile($path, $default) {
    try {
        if (Test-Path -LiteralPath $path) {
            $t = [System.IO.File]::ReadAllText($path, [System.Text.Encoding]::UTF8)
            if ($t.Trim()) { return ($t | ConvertFrom-Json) }
        }
    } catch {}
    return $default
}

function Write-JsonFile($path, $obj) {
    $tmp = "$path.tmp"
    if ($obj -is [array]) {
        $parts = @($obj | ForEach-Object { ConvertTo-Json -InputObject $_ -Depth 30 -Compress })
        $json = "[" + ($parts -join ",") + "]"
    } else {
        $json = ConvertTo-Json -InputObject $obj -Depth 30 -Compress
    }
    [System.IO.File]::WriteAllText($tmp, $json, (New-Object System.Text.UTF8Encoding $false))
    Move-Item -LiteralPath $tmp -Destination $path -Force
}

function ConvertTo-Text($v) {
    if ($null -eq $v) { return "" }
    if ($v -is [string]) { return $v }
    return (ConvertTo-Json -InputObject $v -Depth 30 -Compress)
}

function ConvertTo-Args($v) {
    if ($v -is [System.Management.Automation.PSCustomObject]) {
        $h = [ordered]@{}
        foreach ($p in $v.PSObject.Properties) { $h[$p.Name] = $p.Value }
        return $h
    }
    if ($v -is [string]) {
        try {
            $p = $v | ConvertFrom-Json
            if ($p -is [System.Management.Automation.PSCustomObject]) { return (ConvertTo-Args $p) }
        } catch {}
        return ([ordered]@{ input = $v })
    }
    if ($null -eq $v) { return ([ordered]@{}) }
    return ([ordered]@{ input = $v })
}

function Write-Decision($decision, $reason) {
    if ($HookHost -eq "gemini") {
        # Gemini CLI BeforeTool: {"decision": "deny", "reason": ...} stops the tool.
        if ($decision -eq "allow") { $o = [ordered]@{ decision = "allow" } }
        else { $o = [ordered]@{ decision = "deny"; reason = $reason } }
    } elseif ($HookHost -eq "goose") {
        # goose PreToolUse: {"decision": "block", "reason": ...} stops the tool.
        if ($decision -eq "allow") { $o = [ordered]@{ decision = "allow" } }
        else { $o = [ordered]@{ decision = "block"; reason = $reason } }
    } elseif ($HookHost -eq "codex") {
        # Codex PreToolUse: deny with permissionDecision "deny". An explicit
        # "allow" is reported as unsupported, so an allowed call gets no output.
        if ($decision -eq "allow") { exit 0 }
        $h = [ordered]@{ hookEventName = "PreToolUse"; permissionDecision = "deny"; permissionDecisionReason = $reason }
        $o = [ordered]@{ hookSpecificOutput = $h }
    } elseif ($HookHost -eq "cursor") {
        if ($decision -eq "allow") { $o = [ordered]@{ permission = "allow" } }
        else { $o = [ordered]@{ permission = "deny"; user_message = $reason; agent_message = $reason } }
    } else {
        $h = [ordered]@{ hookEventName = "PreToolUse"; permissionDecision = $decision }
        if ($decision -ne "allow") { $h["permissionDecisionReason"] = $reason }
        $o = [ordered]@{ hookSpecificOutput = $h }
    }
    [Console]::Out.WriteLine((ConvertTo-Json -InputObject $o -Depth 5 -Compress))
    exit 0
}

function Write-Log($d, $line) {
    try { [System.IO.File]::AppendAllText((Join-Path $d "beacon-hook.log"), ((Get-Date -Format "yyyy-MM-ddTHH:mm:ss") + " " + $line + [Environment]::NewLine)) } catch {}
}

# Read stdin as UTF-8
$stdin = [Console]::OpenStandardInput()
$reader = New-Object System.IO.StreamReader($stdin, (New-Object System.Text.UTF8Encoding $false))
$raw = $reader.ReadToEnd()
$ev = $null
try { if ($raw.Trim()) { $ev = $raw | ConvertFrom-Json } } catch { $ev = $null }
if (-not ($ev -is [System.Management.Automation.PSCustomObject])) {
    Write-Decision "deny" "Beacon Firewall: the hook input could not be read, so this tool call was stopped."
}

$name = [string]$ev.hook_event_name
if (-not $name) { $name = [string]$ev.event }  # goose calls it "event"
if ($HookHost -eq "cursor") { $sid = [string]$ev.conversation_id } else { $sid = [string]$ev.session_id }
if (-not $sid) { $sid = "default" }
$d = Get-SessionDir $sid
$reqPath = Join-Path $d "request.json"
$histPath = Join-Path $d "history.json"

if (@("UserPromptSubmit", "beforeSubmitPrompt", "BeforeAgent") -contains $name) {
    $promptText = $ev.prompt
    if (($HookHost -eq "goose") -and ($ev.message -is [string])) { $promptText = $ev.message }  # goose puts the prompt in "message"
    if (($promptText -is [string]) -and $promptText.Trim()) {
        Write-JsonFile $reqPath ([ordered]@{ user_request = $promptText })
    }
    exit 0
}

if (@("PostToolUse", "postToolUse", "AfterTool") -contains $name) {
    $hist = @()
    foreach ($x in @(Read-JsonFile $histPath @())) { if ($x) { $hist += $x } }
    if (@("cursor", "goose") -contains $HookHost) { $out = $ev.tool_output } else { $out = $ev.tool_response }
    $text = ConvertTo-Text $out
    if ($text.Length -gt $MaxOutput) { $text = $text.Substring(0, $MaxOutput) }
    $hist += [ordered]@{ tool = [string]$ev.tool_name; args = (ConvertTo-Args $ev.tool_input); tool_use_id = $(if ($ev.tool_use_id) { [string]$ev.tool_use_id } else { [string]$ev.tool_call_id }); tool_output = $text }
    if ($hist.Count -gt 200) { $hist = $hist[($hist.Count - 200)..($hist.Count - 1)] }
    Write-JsonFile $histPath ([array]$hist)
    exit 0
}

if (($HookHost -eq "goose") -and ($name -eq "PostToolUseFailure")) {
    $hist = @()
    foreach ($x in @(Read-JsonFile $histPath @())) { if ($x) { $hist += $x } }
    $out = $ev.tool_output
    if (-not $out) { $out = $ev.error }
    $text = ConvertTo-Text $out
    if ($text.Length -gt $MaxOutput) { $text = $text.Substring(0, $MaxOutput) }
    $hist += [ordered]@{ tool = [string]$ev.tool_name; args = (ConvertTo-Args $ev.tool_input); tool_use_id = [string]$ev.tool_call_id; tool_output = $text }
    if ($hist.Count -gt 200) { $hist = $hist[($hist.Count - 200)..($hist.Count - 1)] }
    Write-JsonFile $histPath ([array]$hist)
    exit 0
}

if (@("PreToolUse", "preToolUse", "BeforeTool") -notcontains $name) { exit 0 }

$beacon = Find-Beacon
if (-not $beacon) {
    Write-Decision "deny" "Beacon Firewall: beacon-core was not found, so this tool call was stopped. Set BEACON_CORE to the beacon-core path."
}

$reqObj = Read-JsonFile $reqPath $null
$userRequest = ""
if ($reqObj -and $reqObj.user_request) { $userRequest = [string]$reqObj.user_request }
$hist = @()
foreach ($x in @(Read-JsonFile $histPath @())) { if ($x) { $hist += $x } }
$tool = [string]$ev.tool_name
if (-not $tool) { $tool = "unknown" }
$selfProtect = Test-SelfProtect $tool $ev.tool_input
if ($selfProtect) {
    $msg = "Beacon Firewall held this $tool call: $selfProtect"
    if (@("claude", "qwen") -contains $HookHost) { Write-Decision "ask" $msg } else { Write-Decision "deny" $msg }
}
$lockPath = Find-Lock
if ($lockPath -and -not (Test-Path -LiteralPath $lockPath -PathType Leaf)) {
    Write-Decision "deny" ("Beacon Firewall: beacon.lock was not found at $lockPath, so this tool call was stopped.")
}
$mcpTool = Test-McpTool $tool $ev

# v0.17.6: tell the engine the agent's working folder (project root fence).
$cwdVal = ""
if ($ev.cwd) { $cwdVal = [string]$ev.cwd }
if (-not $cwdVal.Trim()) { try { $cwdVal = (Get-Location).ProviderPath } catch { $cwdVal = "" } }

$lines = New-Object System.Collections.ArrayList
$step = 0
foreach ($h in $hist) {
    if (-not $h) { continue }
    $callId = $(if ($ev.tool_use_id) { [string]$ev.tool_use_id } else { [string]$ev.tool_call_id })
    if ($h.tool_use_id -and $callId -and ($h.tool_use_id -eq $callId)) { continue }
    $step++
    $ht = [string]$h.tool; if (-not $ht) { $ht = "unknown" }
    $histCtx = [ordered]@{ description = $userRequest }
    if (Test-McpTool $ht $ev) { $histCtx["domain"] = "mcp" }
    [void]$lines.Add([ordered]@{ session_id = $sid; step = $step; tool = $ht; args = (ConvertTo-Args $h.args); user_request = $userRequest; task_context = $histCtx; cwd = $cwdVal; tool_output = [string]$h.tool_output })
}
$step++
$callCtx = [ordered]@{ description = $userRequest }
if ($mcpTool) { $callCtx["domain"] = "mcp" }
$callEvent = [ordered]@{ session_id = $sid; step = $step; tool = $tool; args = (ConvertTo-Args $ev.tool_input); user_request = $userRequest; task_context = $callCtx; cwd = $cwdVal }
if ($ev.tool_definition) { $callEvent["tool_definition"] = $ev.tool_definition }
[void]$lines.Add($callEvent)

$tmp = Join-Path $d ("check-" + [guid]::NewGuid().ToString("N") + ".jsonl")
$verdict = $null
$reason = ""
try {
    $sb = New-Object System.Text.StringBuilder
    foreach ($l in $lines) { [void]$sb.Append((ConvertTo-Json -InputObject $l -Depth 30 -Compress)); [void]$sb.Append([char]10) }
    [System.IO.File]::WriteAllText($tmp, $sb.ToString(), (New-Object System.Text.UTF8Encoding $false))
    if ($lockPath) {
        $outText = & $beacon check-jsonl $tmp --mode $Mode --lock $lockPath 2>$null | Out-String
    } else {
        $outText = & $beacon check-jsonl $tmp --mode $Mode 2>$null | Out-String
    }
    $outLines = @($outText -split "[\r\n]+" | Where-Object { $_.Trim() })
    if ($outLines.Count -gt 0) {
        $last = $outLines[$outLines.Count - 1] | ConvertFrom-Json
        $verdict = [string]$last.verdict
        $reason = [string]$last.reason
    }
} catch {
    $verdict = $null
} finally {
    Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
}
Write-Log $d ("$name $tool -> $verdict")

if (@("ALLOW", "FLAG") -contains $verdict) { Write-Decision "allow" "" }
if (@("HOLD", "BLOCK") -contains $verdict) {
    $msg = "Beacon Firewall held this $tool call: $reason"
    # Claude Code and Qwen Code support "ask". Codex treats "ask" as a hook
    # failure and runs the call, so Codex, Cursor, Gemini CLI and goose deny.
    if (@("claude", "qwen") -contains $HookHost) { Write-Decision "ask" $msg } else { Write-Decision "deny" $msg }
}
Write-Decision "deny" "Beacon Firewall: no verdict was returned, so this tool call was stopped."
