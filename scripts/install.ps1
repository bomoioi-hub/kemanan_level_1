# Pasang ASAS sebagai skill. Hanya menyalin berkas; tidak memasang dependency.
# Pemakaian: .\scripts\install.ps1 -Target claude|codex|gemini [-Project FOLDER] [-Yes]
param(
    [Parameter(Mandatory = $true)][ValidateSet('claude', 'codex', 'gemini')][string]$Target,
    [string]$Project,
    [switch]$Yes
)
$ErrorActionPreference = 'Stop'
$name = 'ai-security-audit-skill'
$src = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
$dirs = @{ claude = '.claude'; codex = '.agents'; gemini = '.gemini' }
if ($Project) { $base = (Resolve-Path -LiteralPath $Project).Path } else { $base = $HOME }
$dest = Join-Path (Join-Path (Join-Path $base $dirs[$Target]) 'skills') $name

if (-not (Get-Command python -ErrorAction SilentlyContinue)) {
    Write-Warning 'python tidak ditemukan di PATH. Skill memerlukan Python 3.9 atau lebih baru.'
}
Write-Host "Sumber : $src"
Write-Host "Tujuan : $dest"
if ((Test-Path -LiteralPath $dest) -and -not (Test-Path -LiteralPath (Join-Path $dest 'SKILL.md'))) {
    throw 'Tujuan sudah ada dan bukan skill ini. Dibatalkan.'
}
if (-not $Yes) {
    $jawab = Read-Host 'Lanjutkan? [y/N]'
    if ($jawab -notin @('y', 'Y', 'ya', 'Ya')) { Write-Host 'Dibatalkan.'; exit 1 }
}
New-Item -ItemType Directory -Force -Path (Join-Path $dest 'scripts') | Out-Null
foreach ($item in 'modules', 'core', 'rules', 'config', 'templates', 'dashboard', 'adapters') {
    $to = Join-Path $dest $item
    if (Test-Path -LiteralPath $to) { Remove-Item -LiteralPath $to -Recurse -Force }
    Copy-Item -LiteralPath (Join-Path $src $item) -Destination $to -Recurse
}
Copy-Item -LiteralPath (Join-Path $src 'SKILL.md'), (Join-Path $src 'LICENSE') -Destination $dest -Force
Copy-Item -LiteralPath (Join-Path (Join-Path $src 'scripts') 'audit.py') -Destination (Join-Path $dest 'scripts') -Force
Get-ChildItem -LiteralPath $dest -Recurse -Directory -Filter '__pycache__' | Remove-Item -Recurse -Force
Write-Host 'Terpasang. Buka sesi baru, lalu tulis: AUDIT SECURITY'
