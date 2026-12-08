#requires -Version 7.4
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$PreparedBody,
    [Parameter(Mandatory)][string]$PublicKey,
    [Parameter(Mandatory)][string]$SignatureOutput,
    [Parameter(Mandatory)][ValidateRange(1, [uint64]::MaxValue)][uint64]$Epoch,
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-fA-F]{64}$')][string]$ApprovedBodySha256,
    [string]$KeyName = 'OpenHC-iPad.P1.StartPolicy.P256.v1'
)
$ErrorActionPreference = 'Stop'

# Take a single snapshot. Never sign a different body from the one reviewed.
$legacySize = 16 + 7*20 + 32 + 68 + 54
$boundSize = $legacySize + 32
$inputFile = [IO.File]::OpenRead($ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($PreparedBody))
try {
    $size = $inputFile.Length
    if ($size -notin ($legacySize, $boundSize)) { throw 'Expected an unsigned OHCST005 or OHCST006 body.' }
    $body = [byte[]]::new([int]$size)
    $inputFile.ReadExactly($body)
    if ($inputFile.ReadByte() -ne -1) { throw 'The prepared body changed size.' }
} finally { $inputFile.Dispose() }
$hash = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($body))
if ($hash -ne $ApprovedBodySha256) { throw 'Prepared body does not match the approved SHA-256.' }
$tag = [Text.Encoding]::ASCII.GetString($body, 0, 8)
$validFormat = ($tag -ceq 'OHCST005' -and $body.Length -eq $legacySize) -or
    ($tag -ceq 'OHCST006' -and $body.Length -eq $boundSize -and
        [Convert]::ToHexString($body, $legacySize, 32) -cne ('0' * 64))
if (-not $validFormat -or
    [Convert]::ToHexString($body, 8, 8) -ne $Epoch.ToString('X16')) {
    throw 'Prepared body format or deployment epoch does not match.'
}

$provider = [Security.Cryptography.CngProvider]::MicrosoftSoftwareKeyStorageProvider
$key = [Security.Cryptography.CngKey]::Open($KeyName, $provider, [Security.Cryptography.CngKeyOpenOptions]::UserKey)
try {
    if ($key.IsMachineKey -or $key.IsEphemeral -or $key.Algorithm -ne [Security.Cryptography.CngAlgorithm]::ECDsaP256 -or
        $key.ExportPolicy -ne [Security.Cryptography.CngExportPolicies]::None -or
        $key.KeyUsage -ne [Security.Cryptography.CngKeyUsages]::Signing) {
        throw 'Expected a persistent non-exportable user P-256 signing key.'
    }
    $signer = [Security.Cryptography.ECDsaCng]::new($key)
    $verifier = [Security.Cryptography.ECDsa]::Create()
    try {
        $pem = [IO.File]::ReadAllText($ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($PublicKey)).Trim()
        if ($pem -cnotmatch '\A-----BEGIN PUBLIC KEY-----\s+[A-Za-z0-9+/=\r\n]+-----END PUBLIC KEY-----\z') {
            throw 'Expected a single build public-key PEM.'
        }
        $verifier.ImportFromPem($pem)
        if ([Convert]::ToHexString($verifier.ExportSubjectPublicKeyInfo()) -cne
            [Convert]::ToHexString($signer.ExportSubjectPublicKeyInfo())) {
            throw 'Build public key does not match the local signer.'
        }
        $sha = [Security.Cryptography.HashAlgorithmName]::SHA256
        $der = [Security.Cryptography.DSASignatureFormat]::Rfc3279DerSequence
        $signature = $signer.SignData($body, $sha, $der)
        if (-not $verifier.VerifyData($body, $signature, $sha, $der)) { throw 'Detached signature did not verify.' }
        $destination = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($SignatureOutput)
        $outputFile = [IO.File]::Open($destination, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write)
        try { $outputFile.Write($signature, 0, $signature.Length) } finally { $outputFile.Dispose() }
        'OPENHC_DETACHED_SIGNATURE_VERIFIED; RUN_POLICY_SEAL_BEFORE_DEPLOYMENT'
    } finally { $verifier.Dispose(); $signer.Dispose() }
} finally { $key.Dispose() }
