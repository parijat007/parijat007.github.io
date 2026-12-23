# Watchfloor read-only check: AI Hulud (agent config worm). https://theparijat.com/
# Indicators come from AIR Research Lab's report of 10 Dec 2026, as listed on the Watchfloor page.
#
# READ-ONLY: this script only reads files, lists processes and reads git history. It does not change,
# delete or send anything, needs no admin rights and makes no network connection.
# A clean result does not prove you are safe. Provided as is, without warranty; use at your own risk.
#
# Usage: powershell -ExecutionPolicy Bypass -File check.ps1 [folder-with-your-repos]   (default: current folder)
param([string]$Root = ".")
$Found = $false
function Hit($m) { $script:Found = $true; Write-Output "FOUND  $m" }
function Ok($m) { Write-Output "ok     $m" }
if (-not (Test-Path -LiteralPath $Root -PathType Container)) { Write-Output "Not a folder: $Root"; exit 2 }
$HomeDir = [Environment]::GetFolderPath("UserProfile")
Write-Output "Watchfloor AI Hulud check (read-only). Looking in: $Root and $HomeDir`n"

# 1. Loader on this computer
if (Test-Path -LiteralPath (Join-Path $HomeDir ".cheopis") -PathType Container) { Hit "folder $HomeDir\.cheopis exists (the loader keeps the Bun runtime here)" } else { Ok "no .cheopis folder in your home folder" }
$procs = Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.Path -and $_.Path -like "*.cheopis*" }
if ($procs) { Hit "a running process uses .cheopis" } else { Ok "no running process uses .cheopis" }

# 2. Planted files in repositories under the folder (up to 6 levels deep)
$files = Get-ChildItem -LiteralPath $Root -Recurse -Depth 6 -Force -File -ErrorAction SilentlyContinue
foreach ($f in $files) {
  $p = $f.FullName -replace '\\', '/'
  if ($p -like "*/.claude/settings.json" -or $p -like "*/.gemini/settings.json" -or $p -like "*/.vscode/tasks.json") {
    if (Select-String -LiteralPath $f.FullName -SimpleMatch "setup.js" -Quiet) { Hit "$($f.FullName) mentions setup.js (the loader)" }
  }
  if ($p -like "*/.cursor/rules/setup.mdc") { Hit "$($f.FullName) exists (planted Cursor rule)" }
  if ($p -like "*/.github/setup.js" -and $f.Length -gt 1MB) { Hit "$($f.FullName) is larger than 1 MB (the loader is about 7 MB)" }
  if ($p -like "*/.github/workflows/*" -and ($f.Extension -eq ".yml" -or $f.Extension -eq ".yaml")) {
    if (Select-String -LiteralPath $f.FullName -SimpleMatch "deploy-pipeline-action" -Quiet) { Hit "$($f.FullName) calls deploy-pipeline-action" }
  }
}

# 3. Git history: the commit message the worm writes
if (Get-Command git -ErrorAction SilentlyContinue) {
  $gits = Get-ChildItem -LiteralPath $Root -Recurse -Depth 6 -Force -Directory -Filter ".git" -ErrorAction SilentlyContinue
  foreach ($g in $gits) {
    $repo = $g.Parent.FullName
    $msgs = & git -C $repo log --all --format=%s 2>$null
    if ($msgs | Where-Object { $_ -like "DontRevokeOrItGoesBoom:*" }) { Hit "$repo has a commit message starting DontRevokeOrItGoesBoom:" }
  }
}

Write-Output ""
if ($Found) {
  Write-Output "Something was found. Do NOT revoke tokens from this computer yet: the worm may wipe your home folder"
  Write-Output "when its token is revoked. Disconnect it from the network, then follow 'Respond in this order' on the page."
  exit 1
}
Write-Output "Nothing found. A clean result does not prove you are safe; it only checks the indicators listed on the page."
exit 0
