function Get-DnsRootServerAddress
{
	<#
		.SYNOPSIS
		Returns the root server addresses, loading them the first time they are needed.

		.DESCRIPTION
		Importing the module makes no network request. The first call that needs root servers runs
		Helpers\Get-RootHints.ps1 once: a live, TLS-verified fetch of named.root (30 second timeout), falling back to the
		shipped baseline when the fetch fails. The result is kept in the RootServerAddresses variable for the rest of the
		session. A set the caller already placed in RootServerAddresses is used as it is.

		If nothing usable could be loaded, an empty array is returned and the load is NOT retried in the same session
		(a retry would repeat the 30 second wait on every query); lookups then fail closed.

		When the freshly fetched set differs from the shipped baseline, Invoke-RootHintsBaselineOffer says so (or, in an
		interactive console, offers to save it), exactly as it did at import before.

		.OUTPUTS
		[string[]]
	#>
	[CmdletBinding()]
	[OutputType([string[]])]
	param()

	If (1 -band ($env:MyFunctionTraceEnabled -as [Int])) { Write-MyFunctionTrace }

	$current = @($script:RootServerAddresses | Where-Object -FilterScript { $_ })
	if ($current.Count -gt 0)
	{return [string[]]$current}

	if ($script:DnsRootHintsLoadAttempted)
	{return [string[]]@()}
	$script:DnsRootHintsLoadAttempted = $true

	try
	{
		$hints = . (Join-Path -Path $ModuleScriptRoot -ChildPath 'Helpers\Get-RootHints.ps1')
		if ($hints -and $hints.RootServerAddresses)
		{$script:RootServerAddresses = @($hints.RootServerAddresses)}
	}
	catch
	{Write-MyCatchAudit -Source 'Get-DnsRootServerAddress: loading the root hints failed - lookups will fail closed (no root servers)' -ErrorRecord $_}

	try
	{Invoke-RootHintsBaselineOffer}
	catch
	{Write-MyCatchAudit -Source 'Get-DnsRootServerAddress: the root-hints baseline offer failed - skipped, resolution is not affected' -ErrorRecord $_}

	return [string[]]@($script:RootServerAddresses | Where-Object -FilterScript { $_ })
}
