# Ralph loop for Windows PowerShell. Same as ralph.sh; the verify command runs in Git Bash.
#   .\ralph\ralph.ps1 specs\work-orders\001-fraud-ip-detection.md [-Max 15]
param([Parameter(Mandatory=$true)][string]$WorkOrder, [int]$Max = 0)
Set-Location (Join-Path $PSScriptRoot "..")
$text = Get-Content $WorkOrder -Raw
function FM($k) { if ($text -match "(?m)^${k}:\s*([^#\r\n]*)") { $Matches[1].Trim() } }
$id = FM "id"; $verify = FM "verify"; if ($Max -eq 0) { $Max = [int](FM "max_iterations") }; if ($Max -eq 0) { $Max = 10 }
$progress = "specs/progress/$id.md"; New-Item -ItemType Directory -Force specs/progress | Out-Null
if (-not (Test-Path $progress)) { New-Item $progress | Out-Null }
$prompt = (Get-Content ralph/PROMPT.md -Raw).Replace("{{WORK_ORDER}}", $WorkOrder).Replace("{{PROGRESS}}", $progress)
$bash = "C:\Program Files\Git\bin\bash.exe"; if (-not (Test-Path $bash)) { $bash = "bash" }
for ($i = 1; $i -le $Max; $i++) {
  Write-Host "=== Ralph iteration $i/$Max  work order: $WorkOrder"
  claude -p $prompt --permission-mode acceptEdits --allowedTools "Bash(docker:*)" "Bash(go:*)" "Bash(curl:*)" "Bash(bash scripts/*)" "Bash(jq:*)" Read Edit Write Glob Grep 2>&1 | Tee-Object -Append "specs/progress/$id.claude.log"
  & $bash -c $verify
  if ($LASTEXITCODE -eq 0) { Write-Host "=== verify passed after $i iteration(s)"; Add-Content $progress "$(Get-Date -f s) verify passed (iteration $i)"; exit 0 }
}
Write-Host "=== stopped after $Max iterations; verify still failing. See $progress"; exit 1
