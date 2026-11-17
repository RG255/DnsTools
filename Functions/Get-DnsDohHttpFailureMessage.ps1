function Get-DnsDohHttpFailureMessage
{
	<#
		.SYNOPSIS
		Returns the message for a DoH query that got a non-success HTTP status.

		.DESCRIPTION
		Added in 0.8. HttpVersionNotSupported (505) on Windows PowerShell 5.1, which can only speak HTTP/1.1, means the
		endpoint requires HTTP/2 (for example Quad9); that case gets an explanatory message. Any other status is reported as
		"HTTP <status>".

		.PARAMETER StatusCode
		The HTTP status as text (the HttpStatusCode name) or number.

		.PARAMETER IsCore
		$true when running on PowerShell 7+ (HTTP/2 capable).

		.OUTPUTS
		[string]
	#>
	[CmdletBinding()]
	[OutputType([string])]
	param(
		[Parameter(Mandatory)]
		[string]$StatusCode,

		[bool]$IsCore
	)

	If (1 -band ($env:MyFunctionTraceEnabled -as [Int])) { Write-MyFunctionTrace }

	if (-not $IsCore -and ($StatusCode -eq 'HttpVersionNotSupported' -or $StatusCode -eq '505'))
	{return 'this DoH endpoint requires HTTP/2, which needs PowerShell 7 or higher; use DoT (-DoT) or run under pwsh'}
	return "HTTP $StatusCode"
}
