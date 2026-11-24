# Activates ESP-IDF in the current PowerShell session.
# Usage (dot-source it):  . .\tools\idf-env.ps1
#
# Works around an EIM 0.22.0 install where the generated profile leaves
# CMake off PATH, so idf.py fails with '"cmake" must be available on the PATH'.

param([string]$IdfVersion = "v5.5.6")

$profilePath = "C:\Espressif\tools\Microsoft.$IdfVersion.PowerShell_profile.ps1"
if (-not (Test-Path $profilePath)) {
    throw "ESP-IDF $IdfVersion activation script not found at $profilePath. Install it with: eim install -i $IdfVersion"
}
. $profilePath

if (-not (Get-Command cmake -ErrorAction SilentlyContinue)) {
    $cmake = Get-ChildItem "C:\Espressif\tools\cmake" -Recurse -Filter cmake.exe -ErrorAction SilentlyContinue |
        Sort-Object FullName -Descending | Select-Object -First 1
    if ($null -eq $cmake) { throw "CMake not found under C:\Espressif\tools\cmake" }
    $env:PATH = "$($cmake.DirectoryName);$env:PATH"
}

Write-Host "ESP-IDF $IdfVersion ready (cmake: $((Get-Command cmake).Source))"
