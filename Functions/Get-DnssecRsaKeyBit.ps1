function Get-DnssecRsaKeyBit
{
	<#
		.SYNOPSIS
		Returns the modulus size, in bits, of an RSA DNSKEY public key.

		.DESCRIPTION
		Reads the RFC 3110 key format (exponent length, exponent, modulus) and counts the significant bits of the modulus
		(leading zero bytes and leading zero bits do not count). A key that cannot be parsed returns 0, which is below every
		minimum, so a malformed key is never accepted by a size check.

		.PARAMETER PublicKey
		The DNSKEY public key bytes.

		.OUTPUTS
		[int]
	#>
	[CmdletBinding()]
	[OutputType([int])]
	param(
		[AllowNull()]
		[byte[]]$PublicKey
	)

	If (1 -band ($env:MyFunctionTraceEnabled -as [Int])) { Write-MyFunctionTrace }

	if ($null -eq $PublicKey -or $PublicKey.Length -lt 3)
	{return 0}

	$offset = 1
	$expLen = [int]$PublicKey[0]
	if ($expLen -eq 0)
	{
		$expLen = ([int]$PublicKey[1] * 256) + [int]$PublicKey[2]
		$offset = 3
	}
	$modStart = $offset + $expLen
	if ($expLen -lt 1 -or $modStart -ge $PublicKey.Length)
	{return 0}

	while ($modStart -lt $PublicKey.Length -and $PublicKey[$modStart] -eq 0)
	{$modStart++}
	if ($modStart -ge $PublicKey.Length)
	{return 0}

	$first = [int]$PublicKey[$modStart]
	$topBits = 0
	while ($first -gt 0)
	{
		$topBits++
		$first = $first -shr 1
	}
	return ((($PublicKey.Length - $modStart - 1) * 8) + $topBits)
}
