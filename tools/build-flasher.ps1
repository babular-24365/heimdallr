# Builds the firmware and puts it in the web flasher folder, for testing a
# build on your own board before releasing it. Releases are built by GitHub
# Actions (.github/workflows/firmware.yml); see flasher/README.md.
#
#   . .\tools\idf-env.ps1          # once per shell: ESP-IDF on PATH
#   .\tools\build-flasher.ps1      # then this
#
# Writes into flasher\firmware\ the three parts the page flashes plus one
# merged image and SHA256SUMS, and writes flasher\manifest.json for them
# (tools\package_firmware.py, the same step the workflow runs). Those files
# aren't committed: GitHub Pages serves the latest release's images.

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$fw = Join-Path $root 'firmware'

Push-Location $fw
try {
    idf.py build
    if ($LASTEXITCODE -ne 0) { throw 'idf.py build failed' }
    idf.py merge-bin -o heimdallr-merged.bin
    if ($LASTEXITCODE -ne 0) { throw 'idf.py merge-bin failed' }
} finally {
    Pop-Location
}

python (Join-Path $root 'tools\package_firmware.py') --firmware $fw --out (Join-Path $root 'flasher')
if ($LASTEXITCODE -ne 0) { throw 'package_firmware.py failed' }
