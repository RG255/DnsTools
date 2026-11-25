function Get-DnssecNsec3Hash
{
	<#
	.SYNOPSIS
		Computes the NSEC3 hash for a domain name.

	.DESCRIPTION
		Calculates the NSEC3 hash of a domain name using the specified algorithm, iterations, and salt as per RFC 5155.

	.PARAMETER name
		The domain name to hash.

	.PARAMETER Algorithm
		The hash algorithm (currently only 1=SHA-1 is supported).

	.PARAMETER Iterations
		The number of additional hash iterations to perform.

	.PARAMETER salt
		The salt value as a byte array.
	#>
	[CmdletBinding()]
	param(
		[Parameter(Mandatory)]
		[string]$name,

		[Parameter(Mandatory)]
		[int]$Algorithm,   # only 1 (SHA-1) supported for now

		[Parameter(Mandatory)]
		[int]$Iterations,

		[Parameter(Mandatory)]
		[AllowEmptyCollection()][byte[]]$salt
	)

	If (1 -band ($env:MyFunctionTraceEnabled -as [Int])) { Write-MyFunctionTrace }

	if ($Algorithm -ne 1)
	{throw "Get-DnssecNsec3Hash: Only algorithm 1 (SHA-1) is supported (got $Algorithm)."}

	# The shared ceiling is enforced here too, so no caller (including the standalone NXDOMAIN / NODATA proofs) can request unbounded work.
	if (-not (Test-DnssecNsec3IterationLimit -Iterations $Iterations))
	{throw "Get-DnssecNsec3Hash: NSEC3 iteration count $Iterations is outside the allowed range 0..$([int]$script:DnssecMaxNsec3Iterations)."}

	# Canonicalize owner name: lowercase, FQDN, no trailing dot in wire labels
	$labels = [DnsBinaryWriter]::SplitName($name)

	# Convert labels to wire format: <len><label>...<0>
	$nameBytesList = [System.Collections.Generic.List[byte]]::new()
	foreach ($label in $labels)
	{
		$bytes = [DnsBinaryWriter]::LabelBytes([string]$label)
		[void]$nameBytesList.Add([byte]$bytes.Length)
		[void]$nameBytesList.AddRange($bytes)
	}
	[void]$nameBytesList.Add(0) # root label

	$nameBytes = [byte[]]$nameBytesList.ToArray()

	# Initial hash: H( name | salt )
	$sha1 = [System.Security.Cryptography.SHA1]::Create()
	try
	{
		$input0 = New-Object -TypeName System.Collections.Generic.List[byte]
		[void]$input0.AddRange($nameBytes)
		[void]$input0.AddRange($salt)
		$hash = $sha1.ComputeHash([byte[]]$input0.ToArray())

		# Iterative hashing: for i in 1..Iterations: H( hash | salt )
		for ($i = 0; $i -lt $Iterations; $i++)
		{
			$input1 = New-Object -TypeName System.Collections.Generic.List[byte]
			[void]$input1.AddRange($hash)
			[void]$input1.AddRange($salt)
			$hash = $sha1.ComputeHash([byte[]]$input1.ToArray())
		}
	}
	finally
	{$sha1.Dispose()}

	return $hash
}
