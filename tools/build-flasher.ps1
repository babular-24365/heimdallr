# Builds the firmware and refreshes the web flasher's image and manifest.
#
#   . .\tools\idf-env.ps1          # once per shell: ESP-IDF on PATH
#   .\tools\build-flasher.ps1      # then this
#
# Writes into flasher\firmware\ the three parts the page flashes (bootloader,
# partition table, app: written separately so the sensor's saved settings in
# NVS survive an update) plus one merged image for command-line use, and
# writes flasher\manifest.json for them. Offsets come from the build's
# flash_args; the version from PROJECT_VER in firmware\CMakeLists.txt.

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

# flash_args lines look like "0x2000 bootloader/bootloader.bin"; the first line holds the flash settings.
$names = @{ 'bootloader/bootloader.bin' = 'bootloader'; 'partition_table/partition-table.bin' = 'partitions'; 'heimdallr.bin' = 'app' }
$parts = @()
foreach ($line in Get-Content (Join-Path $fw 'build\flash_args')) {
    if ($line -match '^(0x[0-9a-fA-F]+)\s+(\S+)$') {
        $src = $Matches[2]
        if (-not $names.ContainsKey($src)) { throw "unexpected part in flash_args: $src" }
        $name = "heimdallr-$version-$($names[$src]).bin"
        Copy-Item (Join-Path $fw "build\$src") (Join-Path $out $name)
        $parts += "    { ""path"": ""firmware/$name"", ""offset"": ""$($Matches[1])"" }"
    }
}
if ($parts.Count -ne 3) { throw "expected 3 parts in flash_args, found $($parts.Count)" }

# Written from a template: Windows PowerShell's ConvertTo-Json pads oddly.
# LF-only UTF-8 without a BOM, as the repository expects.
$json = @"
{
  "name": "Heimdallr",
  "version": "$version",
  "chip": "ESP32-C5",
  "parts": [
$($parts -join ",`n")
  ],
  "merged": "firmware/$bin"
}
"@
[System.IO.File]::WriteAllText($manifest, ($json -replace "`r`n", "`n") + "`n", (New-Object System.Text.UTF8Encoding $false))

$size = (Get-Item (Join-Path $out $bin)).Length
Write-Output "flasher\firmware\$bin ($size bytes), manifest version $version"
