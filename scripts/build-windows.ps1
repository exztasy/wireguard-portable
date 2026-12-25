param(
    [ValidateSet("amd64", "arm64")]
    [string]$Arch = "amd64",
    [switch]$NoEmbedWintun
)

$ErrorActionPreference = "Stop"
$WintunVer = "0.14.1"
$WintunUrl = "https://www.wintun.net/builds/wintun-$WintunVer.zip"
$WintunSha256 = "07C256185D6EE3652E09FA55C0B673E2624B565E02C4B9091C79CA7D2F24EF51"

$RootDir = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
Set-Location $RootDir

New-Item -ItemType Directory -Force -Path "dist" | Out-Null

$BuildTags = @()
if (-not $NoEmbedWintun) {
    Write-Host "==> Downloading & verifying official signed Wintun $WintunVer ($Arch)..."
    $TmpZip = Join-Path $env:TEMP "wintun-$WintunVer.zip"
    Invoke-WebRequest -Uri $WintunUrl -OutFile $TmpZip -UseBasicParsing

    $ActualHash = (Get-FileHash -Algorithm SHA256 $TmpZip).Hash.ToUpperInvariant()
    if ($ActualHash -ne $WintunSha256) {
        throw "Wintun SHA-256 mismatch! Got $ActualHash, expected $WintunSha256"
    }

    $TmpExtract = Join-Path $env:TEMP "wintun-$WintunVer-extract"
    if (Test-Path $TmpExtract) { Remove-Item -Recurse -Force $TmpExtract }
    Expand-Archive -Path $TmpZip -DestinationPath $TmpExtract -Force

    New-Item -ItemType Directory -Force -Path "internal\tunnel\wintun_embed" | Out-Null
    Copy-Item (Join-Path $TmpExtract "wintun\bin\$Arch\wintun.dll") "internal\tunnel\wintun_embed\wintun.dll" -Force
    Copy-Item "internal\tunnel\wintun_embed\wintun.dll" "dist\wintun.dll" -Force
    $BuildTags = @("-tags", "embed_wintun")
}

$OutExe = "dist\wireguard-portable-windows-$Arch.exe"
Write-Host "==> Building $OutExe..."
$env:GOOS = "windows"
$env:GOARCH = $Arch
$env:CGO_ENABLED = "0"

& go build @BuildTags -trimpath -ldflags="-H=windowsgui -s -w" -o $OutExe .\cmd\wireguard-portable
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "==> Done! Portable binary created at $OutExe"
