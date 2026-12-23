function Test-DnsNameBelow
{
	<#
		.SYNOPSIS
		Tests whether a domain name lies strictly below another, label by label.

		.DESCRIPTION
		Used by the DNSSEC checks to decide whether a zone, signer or NSEC owner contains a name. Text "ends with" is not
		enough: in presentation form an escaped dot belongs to its label, so 'x\.example.com' is the label 'x.example'
		under 'com' and is NOT below 'example.com'.

		.PARAMETER Name
		The name that may be below Ancestor.

		.PARAMETER Ancestor
		The possible parent or higher ancestor ('' or '.' is the root).

		.OUTPUTS
		[bool] True when every label of Ancestor matches the rightmost labels of Name and Name has more labels.
	#>
	[CmdletBinding()]
	[OutputType([bool])]
	param(
		[Parameter(Mandatory)]
		[AllowEmptyString()]
		[string]$Name,

		[Parameter(Mandatory)]
		[AllowEmptyString()]
		[string]$Ancestor
	)

	# Traced with -Option 5, 6 or 7 only: called for every name pair during chain checks.
	If ((4 -band ($env:MyFunctionTraceEnabled -as [Int])) -and (Get-Command -Name Write-MyFunctionTrace -ErrorAction SilentlyContinue)) { Write-MyFunctionTrace }

	$nameLabels = @([DnsBinaryWriter]::SplitName($Name.Trim()) | Where-Object -FilterScript { $_ -ne '' })
	$ancestorLabels = @([DnsBinaryWriter]::SplitName($Ancestor.Trim()) | Where-Object -FilterScript { $_ -ne '' })
	$offset = $nameLabels.Count - $ancestorLabels.Count
	if ($offset -le 0)
	{return $false}
	for ($i = 0; $i -lt $ancestorLabels.Count; $i++)
	{
		if ($nameLabels[$offset + $i] -ne $ancestorLabels[$i])
		{return $false}
	}
	return $true
}
