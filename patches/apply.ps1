param(
  [string]$Target = (Join-Path $PSScriptRoot "..")
)

if (!(Test-Path $Target)) {
  Write-Error "Target not found: $Target"
  exit 1
}

$patches = Get-ChildItem -Path $PSScriptRoot -Filter "[0-9]*.patch" | Sort-Object Name
if ($patches.Count -eq 0) {
  Write-Error "No patches found in $PSScriptRoot"
  exit 1
}

foreach ($p in $patches) {
  Write-Host "==> $($p.Name)"
  if (Get-Command git -ErrorAction SilentlyContinue) {
    git -C $Target apply --whitespace=nowarn $p.FullName
  } else {
    throw "git is required on Windows to apply these patches (install Git for Windows)."
  }
}
Write-Host "Done."
