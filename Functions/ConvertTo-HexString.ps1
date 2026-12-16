# Traced with -Option 5, 6 or 7 only: converter, runs once per record or byte array.
function ConvertTo-HexString
{
	<#
	.SYNOPSIS
		Converts a byte array to a hexadecimal string.

	.DESCRIPTION
		Converts each byte in an array to its two-digit hexadecimal representation and joins them into a single string.

	.PARAMETER bytes
		The byte array to convert to hexadecimal.
	#>
	param([byte[]]$bytes)

	If ((4 -band ($env:MyFunctionTraceEnabled -as [Int])) -and (Get-Command -Name Write-MyFunctionTrace -ErrorAction SilentlyContinue)) { Write-MyFunctionTrace }

	-join ($bytes | ForEach-Object -Process {$_.ToString('x2')})
}