# Install Reckless with the installer of this version in release_assets/, made by
# `just build-all` on Linux. Run by `just install`.

$ErrorActionPreference = 'Stop'

function Stop-Install([string]$Message) {
    [Console]::Error.WriteLine($Message)
    exit 1
}

Set-Location (Join-Path $PSScriptRoot '..\..')

# As a git alias, version.sh runs with the bash of Git for Windows, which is not in PATH.
$version = git -c 'alias.asset-version=!bash contrib/release/version.sh' asset-version
if ($LASTEXITCODE -ne 0) {
    Stop-Install 'The version of this commit is not found.'
}

$signed = "release_assets\reckless-$version-setup.exe"
$unsigned = "release_assets\reckless-$version-setup-noncodesigned.exe"
if (Test-Path $signed) {
    $setup = $signed
} elseif (Test-Path $unsigned) {
    $setup = $unsigned
} else {
    Stop-Install "$signed or $unsigned is missing: copy one from the Linux computer that ran 'just build-all'."
}

# It asks for elevation, installs the program with its Start Menu shortcut and starts it.
$process = Start-Process -FilePath (Resolve-Path $setup).Path -PassThru
$process.WaitForExit()
if ($process.ExitCode -ne 0) {
    Stop-Install "The installer failed with code $($process.ExitCode)."
}
