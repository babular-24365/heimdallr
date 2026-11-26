# Builds the firmware and refreshes the web flasher's image and manifest.
#
#   . .\tools\idf-env.ps1          # once per shell: ESP-IDF on PATH
#   .\tools\build-flasher.ps1      # then this
#
# Writes flasher\firmware\heimdallr-<version>.bin (one merged image, flashed at
# offset 0) and points flasher\manifest.json at it. The version comes from
# PROJECT_VER in firmware\CMakeLists.txt.

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$fw = Join-Path $root 'firmware'
$out = Join-Path $root 'flasher\firmware'
$manifest = Join-Path $root 'flasher\manifest.json'

$cmake = Get-Content (Join-Path $fw 'CMakeLists.txt') -Raw
if ($cmake -notmatch 'PROJECT_VER\s+"([^"]+)"') { throw 'PROJECT_VER not found in firmware\CMakeLists.txt' }
$version = $Matches[1]

Push-Location $fw
try {
    idf.py build
    if ($LASTEXITCODE -ne 0) { throw 'idf.py build failed' }
    idf.py merge-bin -o heimdallr-merged.bin
    if ($LASTEXITCODE -ne 0) { throw 'idf.py merge-bin failed' }
} finally {
    Pop-Location
}

New-Item -ItemType Directory -Force $out | Out-Null
Get-ChildItem $out -Filter 'heimdallr-*.bin' | Remove-Item -Confirm:$false
$bin = "heimdallr-$version.bin"
Copy-Item (Join-Path $fw 'build\heimdallr-merged.bin') (Join-Path $out $bin)

# Written from a template: Windows PowerShell's ConvertTo-Json pads oddly.
# LF-only UTF-8 without a BOM, as the repository expects.
$json = @"
{
  "name": "Heimdallr",
  "version": "$version",
  "new_install_prompt_erase": true,
  "builds": [
    {
      "chipFamily": "ESP32-C5",
      "improv": false,
      "parts": [
        { "path": "firmware/$bin", "offset": 0 }
      ]
    }
  ]
}
"@
[System.IO.File]::WriteAllText($manifest, ($json -replace "`r`n", "`n") + "`n", (New-Object System.Text.UTF8Encoding $false))

$size = (Get-Item (Join-Path $out $bin)).Length
Write-Output "flasher\firmware\$bin ($size bytes), manifest version $version"
