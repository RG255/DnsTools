function Write-DnsTlsDetail
{
	<#
		.SYNOPSIS
		Reports the TLS server certificate of a DoT / DoH query: issuer in the verbose output, one warning when its
		revocation status is unknown.

		.DESCRIPTION
		Writes one verbose line with the certificate subject, issuer, not-after date, TLS version and revocation status, so
		who vouched for the resolver's certificate is visible with -Verbose. When the revocation status could not be
		determined and the connection was allowed anyway, one warning line says so. Nothing is written when there is no
		certificate information.

		.PARAMETER TlsInfo
		The TlsInfo object of a DoT or DoH client (Subject, Issuer, NotAfter, Protocol, RevocationStatus, RevocationNote).
	#>
	[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
		Justification = 'Only writes verbose / warning text; Write here does not change system state.')]
	[CmdletBinding()]
	param(
		[AllowNull()]
		$TlsInfo
	)

	If (1 -band ($env:MyFunctionTraceEnabled -as [Int])) { Write-MyFunctionTrace }

	if ($null -eq $TlsInfo)
	{return}

	Write-Verbose -Message ('TLS server certificate: subject [{0}], issuer [{1}], not after {2}, protocol {3}, revocation status {4}' -f $TlsInfo.Subject, $TlsInfo.Issuer, $TlsInfo.NotAfter.ToString('yyyy-MM-dd'), $TlsInfo.Protocol, $TlsInfo.RevocationStatus)
	if ($TlsInfo.RevocationStatus -eq 'Unknown')
	{Write-Warning -Message ('TLS certificate revocation status could not be determined (issuer [{0}]); the connection was allowed. Use -RequireRevocationStatus to refuse such connections.' -f $TlsInfo.Issuer)}
}
