<#
	.SYNOPSIS
	OPT-IN manual live check: DnsTools' certificate check refuses a genuinely revoked server certificate.

	.DESCRIPTION
	Not a Pester test and not run by any suite or by the release chain. Needs outbound HTTPS. Sends one plain GET of the root
	path per host, prints no headers and no response bodies, and sends nothing of the user's.

	Checks (each prints PASS, FAIL or SKIPPED):
	1. Strict mode (FailOnUnknownRevocation = $true) against each public revoked-certificate test site: the request is refused and
	   the check recorded Revoked.
	2. Lenient mode against the same sites: a revoked certificate is refused as well, and the check recorded Revoked.
	3. Positive control against a normal public HTTPS host: the check recorded Good, so a network fault is not mistaken for a pass.

	A site whose certificate has expired (GRC's did on 2026-10-19) or that is unreachable is SKIPPED, never PASS and never FAIL. A site counts as proof only when it is in date and the check recorded Revoked.

	If a test site or the control host cannot be reached (DNS or TCP failure, no TLS handshake recorded) the affected checks are
	SKIPPED / UNREACHABLE, never PASS. The Unknown outcome (revocation responder unreachable) is not exercised here: it is covered
	by the hand-built classifier tests only.

	Exit code: 0 all checks PASS; 1 at least one FAIL; 2 nothing failed but at least one check was SKIPPED.

	.PARAMETER ModulePath
	Path of the DnsTools manifest to import. Default: the manifest of the module folder this script sits in.

	.PARAMETER RevokedHost
	One or more hosts that serve a revoked certificate. Default: revoked.badssl.com, the DigiCert chain-demo revoked host and revoked.grc.com.

	.PARAMETER ControlHost
	Host with a good certificate, for the positive control.

	.EXAMPLE
	powershell.exe -NoProfile -File .\Test-RevokedCertificate.ps1
	pwsh.exe -NoProfile -File .\Test-RevokedCertificate.ps1
#>
[CmdletBinding()]
param(
	[string]$ModulePath = '',
	[string[]]$RevokedHost = @('revoked.badssl.com', 'digicert-tls-ecc-p384-root-g5-revoked.chain-demos.digicert.com', 'revoked.grc.com'),
	[string]$ControlHost = 'dns.google'
)

$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Net.Http
if ($ModulePath -eq '')
{
	$here = Split-Path -Path $MyInvocation.MyCommand.Path -Parent
	$ModulePath = Join-Path -Path (Split-Path -Path (Split-Path -Path $here -Parent) -Parent) -ChildPath 'DnsTools.psd1'
}
$module = Import-Module -Name $ModulePath -Force -WarningAction SilentlyContinue -PassThru

$results = New-Object -TypeName System.Collections.Generic.List[object]

function Add-Result
{
	param([string]$Name, [string]$Verdict, [string]$Detail)
	$results.Add([pscustomobject]@{ Name = $Name; Verdict = $Verdict; Detail = $Detail })
	Write-Host ('{0,-8} {1} - {2}' -f $Verdict, $Name, $Detail)
}

# One GET of the root path with a fresh check. Returns what happened, never the response content.
function Invoke-Probe
{
	param([string]$HostName, [bool]$Strict)
	$handler = New-Object -TypeName System.Net.Http.HttpClientHandler
	# The helper is internal to the module, so it is called in the module's scope.
	$check = & $module { param($h) New-DnsTlsCertificateCheck -HttpHandler $h } $handler
	$check.FailOnUnknownRevocation = $Strict
	$http = New-Object -TypeName System.Net.Http.HttpClient -ArgumentList $handler
	$http.Timeout = [TimeSpan]::FromSeconds(30)
	$completed = $false
	$errorText = ''
	try
	{
		$response = $http.GetAsync("https://$HostName/").GetAwaiter().GetResult()
		$completed = $true
		$response.Dispose()
	}
	catch
	{
		$errorText = $_.Exception.Message
		$inner = $_.Exception.InnerException
		while ($null -ne $inner) { $errorText = $inner.Message; $inner = $inner.InnerException }
	}
	finally
	{
		$http.Dispose()
	}
	[pscustomobject]@{
		Completed  = $completed
		Error      = $errorText
		Handshake  = ($null -ne $check.Last)
		Status     = if ($null -ne $check.Last) { $check.Last.RevocationStatus } else { '' }
		Note       = if ($null -ne $check.Last) { $check.Last.RevocationNote } else { '' }
		NotAfter   = if ($null -ne $check.Last) { $check.Last.NotAfter } else { [datetime]::MaxValue }
	}
}

foreach ($revHost in $RevokedHost)
{
	foreach ($strict in $true, $false)
	{
		$mode = if ($strict) { 'strict' } else { 'lenient' }
		$name = "revoked certificate refused ($mode) - $revHost"
		try
		{
			$p = Invoke-Probe -HostName $revHost -Strict $strict
			if (-not $p.Handshake)
			{Add-Result $name 'SKIPPED' "UNREACHABLE: no TLS handshake with $revHost ($($p.Error))"}
			elseif ($p.Completed)
			{Add-Result $name 'FAIL' "the request was ACCEPTED (check recorded '$($p.Status)')"}
			elseif ($p.Status -eq 'Revoked')
			{Add-Result $name 'PASS' 'refused, check recorded Revoked'}
			elseif ($p.Status -eq 'Rejected')
			{
				# Refused for another reason (for example the site's certificate has expired): fail-closed, but it proves nothing about Revoked.
				$expiry = ''
				if ($p.NotAfter -lt (Get-Date)) { $expiry = "; the certificate expired on $($p.NotAfter.ToString('yyyy-MM-dd')), so the site is not serving a revoked in-date certificate" }
				Add-Result $name 'SKIPPED' "INCONCLUSIVE: refused but recorded Rejected, not Revoked ($($p.Note))$expiry"
			}
			else
			{Add-Result $name 'FAIL' "refused, but the check recorded '$($p.Status)' ($($p.Note)) instead of Revoked"}
		}
		catch
		{Add-Result $name 'FAIL' "unexpected error: $($_.Exception.Message)"}
	}
}

try
{
	$p = Invoke-Probe -HostName $ControlHost -Strict $true
	if (-not $p.Handshake)
	{Add-Result 'positive control (good certificate accepted)' 'SKIPPED' "UNREACHABLE: no TLS handshake with $ControlHost ($($p.Error))"}
	elseif ($p.Status -eq 'Good' -and $p.Completed)
	{Add-Result 'positive control (good certificate accepted)' 'PASS' 'accepted, check recorded Good'}
	else
	{Add-Result 'positive control (good certificate accepted)' 'FAIL' "check recorded '$($p.Status)' ($($p.Note)); completed=$($p.Completed)"}
}
catch
{Add-Result 'positive control (good certificate accepted)' 'FAIL' "unexpected error: $($_.Exception.Message)"}

# A revoked-site PASS only means something if the control reached a Good result.
$control = $results[$results.Count - 1]
if ($control.Verdict -ne 'PASS')
{
	for ($i = 0; $i -lt $results.Count - 1; $i++)
	{
		if ($results[$i].Verdict -eq 'PASS')
		{
			$results[$i].Verdict = 'SKIPPED'
			Write-Host "SKIPPED  $($results[$i].Name) - downgraded: the positive control did not pass, so the result is not trusted"
		}
	}
}

$failed = @($results | Where-Object -FilterScript { $_.Verdict -eq 'FAIL' }).Count
$skipped = @($results | Where-Object -FilterScript { $_.Verdict -eq 'SKIPPED' }).Count
Write-Host ("Host: {0} {1}.  FAIL={2} SKIPPED={3}" -f $PSVersionTable.PSEdition, $PSVersionTable.PSVersion, $failed, $skipped)
if ($failed -gt 0) { exit 1 }
if ($skipped -gt 0) { exit 2 }
exit 0
