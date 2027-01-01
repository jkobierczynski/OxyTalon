<#
.SYNOPSIS
Sign a release's Windows programs on the maintainer's own PC.

.DESCRIPTION
The key stays with the certificate: in SimplySign Desktop (log in first), on a
smart card or in the Windows certificate store. Nothing that could sign is
stored on GitHub. docs/RELEASES.md, "Sign the Windows programs", explains it.

  sign-on-pc.ps1 -Try              sign a copy of the latest release's programs,
                                   show the result and send nothing
  sign-on-pc.ps1 -Version 1.2.0    take the programs of the draft release
                                   v1.2.0, sign them, hand them back and have
                                   GitHub check them and finish the draft

Only programs that the release workflow built at that tag get signed: their
attestation is verified first. Needs the GitHub CLI (gh 2.67 or newer, signed
in) and signtool (Windows SDK). Works in Windows PowerShell 5.1 and later.

-Thumbprint names the certificate where there is more than one.
-Archive and -Out sign a local archive instead (rehearse-signing.yml).
#>
[CmdletBinding(DefaultParameterSetName = 'Release')]
param(
  [Parameter(Mandatory, ParameterSetName = 'Release')] [ValidatePattern('^\d+\.\d+\.\d+(-[0-9A-Za-z.]+)?$')] [string] $Version,
  [Parameter(Mandatory, ParameterSetName = 'Try')] [switch] $Try,
  [Parameter(Mandatory, ParameterSetName = 'Local')] [string] $Archive,
  [Parameter(Mandatory, ParameterSetName = 'Local')] [string] $Out,
  [string] $Thumbprint,
  [string] $TimestampUrl = 'http://time.certum.pl'
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2
$Repo = 'jkobierczynski/OxyTalon'
$Programs = 'oxytalon.exe', 'oxytalon-desktop.exe'
# take-draft.sh looks for this name.
$Asset = 'windows-signed-on-pc.zip'

function Invoke-Checked([string] $What, [scriptblock] $Command) {
  $global:LASTEXITCODE = 0
  & $Command
  if ($LASTEXITCODE -ne 0) { throw "$What failed (exit code $LASTEXITCODE)." }
}

function Find-SignTool {
  $found = Get-Command signtool.exe -ErrorAction SilentlyContinue | Select-Object -First 1
  if ($found) { return $found.Source }
  $kits = Join-Path ${env:ProgramFiles(x86)} 'Windows Kits\10\bin\*\x64\signtool.exe'
  $found = Get-Item $kits -ErrorAction SilentlyContinue |
    Sort-Object { [version] $_.Directory.Parent.Name } | Select-Object -Last 1
  if ($found) { return $found.FullName }
  throw ('signtool.exe is not on this PC. Install "Windows SDK Signing Tools for Desktop Apps" ' +
    'from https://developer.microsoft.com/windows/downloads/windows-sdk/ and run this again.')
}

function Get-SignerName($Certificate) { $Certificate.GetNameInfo('SimpleName', $false) }

function Find-Certificate {
  $now = Get-Date
  $all = @(Get-ChildItem Cert:\CurrentUser\My -CodeSigningCert |
      Where-Object { $_.HasPrivateKey -and $_.NotBefore -le $now -and $_.NotAfter -gt $now })
  if ($Thumbprint) {
    $all = @($all | Where-Object { $_.Thumbprint -eq ($Thumbprint -replace '\s') })
  } elseif (-not $Archive) {
    # Who signs OxyTalon, once that is written down.
    $signers = Get-Content -Raw (Join-Path $PSScriptRoot 'signers.json') | ConvertFrom-Json
    if ($signers.windows) { $all = @($all | Where-Object { (Get-SignerName $_) -eq $signers.windows.name }) }
  }
  if ($all.Count -eq 0) {
    throw 'No usable code signing certificate found. Log in to SimplySign Desktop, wait until it shows the certificate, and run this again.'
  }
  if ($all.Count -gt 1) {
    $all | ForEach-Object { Write-Host "$($_.Thumbprint)  $(Get-SignerName $_), until $($_.NotAfter.ToString('yyyy-MM-dd'))" }
    throw 'There is more than one code signing certificate. Name the one to use with -Thumbprint.'
  }
  $all[0]
}

# Signs the two programs of a release archive into a new archive of just those.
function New-SignedPrograms([string] $From, [string] $To) {
  $certificate = Find-Certificate
  $signtool = Find-SignTool
  $unpacked = Join-Path $work 'unpacked'
  Expand-Archive -LiteralPath $From -DestinationPath $unpacked
  $top = Join-Path $unpacked ([IO.Path]::GetFileNameWithoutExtension($From))
  $files = @($Programs | ForEach-Object { Join-Path $top $_ })
  Write-Host "Signing as $(Get-SignerName $certificate). SimplySign may ask for your PIN."
  # The timestamp keeps the signature valid after the certificate has expired.
  Invoke-Checked 'Signing' {
    & $signtool sign /sha1 $certificate.Thumbprint /fd sha256 /tr $TimestampUrl /td sha256 `
      /d OxyTalon /du "https://github.com/$Repo" $files | Out-Host
  }
  foreach ($file in $files) {
    $s = Get-AuthenticodeSignature -LiteralPath $file
    if ($s.Status -ne 'Valid') { throw "$(Split-Path -Leaf $file): $($s.Status), $($s.StatusMessage)" }
    if (-not $s.TimeStamperCertificate) { throw "$(Split-Path -Leaf $file) has no timestamp." }
    Write-Host ("{0}: {1}, signed by '{2}', timestamp by '{3}'" -f (Split-Path -Leaf $file), $s.Status,
      (Get-SignerName $s.SignerCertificate), (Get-SignerName $s.TimeStamperCertificate))
  }
  Compress-Archive -LiteralPath $files -DestinationPath $To -Force
}

# The Windows archive of a release, if the release workflow built it at its tag.
function Get-BuiltArchive([string] $Tag) {
  $name = "oxytalon-$($Tag.Substring(1))-windows-x86_64.zip"
  Invoke-Checked 'The download' { gh release download $Tag --repo $Repo --dir $work --pattern $name }
  $file = Join-Path $work $name
  $commit = Invoke-Checked 'Finding the commit' { gh api "repos/$Repo/commits/$Tag" --jq .sha }
  Invoke-Checked 'Checking where the programs come from' {
    gh attestation verify $file --repo $Repo --signer-workflow "$Repo/.github/workflows/release.yml" `
      --source-ref "refs/tags/$Tag" --source-digest $commit --deny-self-hosted-runners | Out-Host
  }
  $file
}

$work = Join-Path ([IO.Path]::GetTempPath()) ('oxytalon-sign-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory $work | Out-Null
try {
  if ($Archive) {
    New-SignedPrograms (Resolve-Path -LiteralPath $Archive).ProviderPath $Out
    return
  }
  if (-not (Get-Command gh -ErrorAction SilentlyContinue)) {
    throw 'The GitHub CLI is not on this PC. Install it from https://cli.github.com, run "gh auth login" and then this again.'
  }
  $signed = Join-Path $work $Asset
  if ($Try) {
    $tag = Invoke-Checked 'Finding the latest release' { gh api "repos/$Repo/releases/latest" --jq .tag_name }
    New-SignedPrograms (Get-BuiltArchive $tag) $signed
    Write-Host "`nIt works. This was a copy of $tag; nothing was sent anywhere."
    return
  }
  $tag = "v$Version"
  $draft = Invoke-Checked "Finding the draft release $tag (is the Release workflow done?)" {
    gh release view $tag --repo $Repo --json isDraft --jq .isDraft
  }
  if ($draft -ne 'true') { throw "$tag is already published, so its programs stay as they are." }
  New-SignedPrograms (Get-BuiltArchive $tag) $signed
  Invoke-Checked 'The upload' { gh release upload $tag $signed --repo $Repo --clobber }
  Invoke-Checked 'Starting the check on GitHub' { gh workflow run release.yml --repo $Repo --ref $tag -f finish=true }
  Write-Host "`nSigned. GitHub now checks the programs and finishes the draft:"
  Write-Host "https://github.com/$Repo/actions/workflows/release.yml"
  Write-Host "Publish $tag when its title no longer says that Windows is not signed."
} finally {
  Remove-Item -Recurse -Force $work -ErrorAction SilentlyContinue
}
