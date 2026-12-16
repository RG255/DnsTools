# VENDORED from CommonScripts\0.2\Functions\Disable-MyFunctionTrace.ps1 by Sync-SharedUtilities [SHA256 130C31F0BBE965F529453B70EA7A068D4F9249ED90955EF1C9BD2C2572454C98] - DO NOT EDIT (edit the master; Deploy-Modules re-syncs).
# never traced: trace/catch-audit facility itself, a stamp could recurse into the trace writer
Function Disable-MyFunctionTrace
{
	<#
		.SYNOPSIS
		Turns OFF function-call tracing for this process (the default).

		.DESCRIPTION
		2026-09-15. Clears $env:MyFunctionTraceEnabled. Every instrumented function's external
		If (1 -band ($env:MyFunctionTraceEnabled -as [Int])) { Write-MyFunctionTrace } guard then skips
		the call entirely (no function-call overhead, not just a no-op write) - see
		Write-MyFunctionTrace's own doc for why that guard is external rather than a self-check inside
		the writer, and Enable-MyFunctionTrace's own doc for why the env var is a bitmask (2026-09-16).

		Also clears $env:MyFunctionTraceFilter, so an old filter cannot silently hide output next time.
		Keeps $env:MyFunctionTraceSessionId, so the next Enable-MyFunctionTrace appends to the same log.

		.EXAMPLE
		Disable-MyFunctionTrace
	#>
	[CmdletBinding()]
	Param ()
	$env:MyFunctionTraceEnabled = $null
	$env:MyFunctionTraceFilter = $null
	Write-Output -InputObject 'Function-call tracing is OFF for this process (the default).'
}
