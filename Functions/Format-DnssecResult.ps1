# Traced with -Option 5, 6 or 7 only: formatter, runs once per result.
function Format-DnssecResult
{
	<#
	.SYNOPSIS
		Formats a DNSSEC validation result for display.

	.DESCRIPTION
		Converts a DNSSEC validation result object into a human-readable formatted string.

	.PARAMETER result
		The DNSSEC validation result object to format.
	#>
	param(
		[psobject]$result
	)

	If ((4 -band ($env:MyFunctionTraceEnabled -as [Int])) -and (Get-Command -Name Write-MyFunctionTrace -ErrorAction SilentlyContinue)) { Write-MyFunctionTrace }


	if (-not $result)
	{return 'No result'}

	# The label follows the validation status when there is one: only Bogus is BOGUS.
	$status = 'NOT VALIDATED'
	$statusProperty = $result.PSObject.Properties['Status']
	$statusValue = ''
	if ($statusProperty -and $statusProperty.Value)
	{$statusValue = [string]$statusProperty.Value}
	if ($statusValue -eq 'Bogus')
	{$status = 'BOGUS'}
	if ($statusValue -in 'Insecure', 'Unsigned')
	{$status = 'NOT SIGNED (' + $statusValue + ')'}
	if ($statusValue -eq 'Indeterminate')
	{$status = 'INDETERMINATE'}
	if ($result.Valid)
	{$status = 'VALID'}

	$msg = "DNSSEC Status: $status`nReason: $($result.Reason)"

	if ($result.PSObject.Properties['Answer'] -and $result.Answer)
	{
		$msg += "`nAnswers:`n"
		foreach ($a in $result.Answer)
		{$msg += "  $($a.Name) $($a.Type) $($a.RDataObject)`n"}
	}

	return $msg
}