function Resolve-DnsClientError
{
	<#
		.SYNOPSIS
		Returns the real error text of an exception that a Task (or a wrapper) has buried.

		.DESCRIPTION
		Waiting on a task with .Result throws an AggregateException whose own text ("One or more errors occurred.") says
		nothing, and an HttpRequestException on Windows PowerShell 5.1 usually carries the useful part (the underlying
		WebException, the TLS failure) several levels down. This walks AggregateException and InnerException and joins the
		distinct messages, outermost first, skipping the generic Aggregate text.

		.PARAMETER Exception
		The exception to describe.

		.OUTPUTS
		[string]
	#>
	[CmdletBinding()]
	[OutputType([string])]
	param(
		[Parameter(Mandatory)]
		[System.Exception]$Exception
	)

	If (1 -band ($env:MyFunctionTraceEnabled -as [Int])) { Write-MyFunctionTrace }

	$parts = New-Object -TypeName System.Collections.Generic.List[string]
	$stack = New-Object -TypeName System.Collections.Generic.Stack[System.Exception]
	$stack.Push($Exception)
	$guard = 0
	while ($stack.Count -gt 0 -and $guard -lt 32)
	{
		$guard++
		$e = $stack.Pop()
		if ($e -is [System.AggregateException])
		{
			$inner = @($e.InnerExceptions)
			for ($i = $inner.Count - 1; $i -ge 0; $i--)
			{$stack.Push($inner[$i])}
			if ($inner.Count -gt 0)
			{continue}
		}
		$msg = $e.Message
		if ($msg -and -not $parts.Contains($msg))
		{$parts.Add($msg)}
		if ($e.InnerException -and $e -isnot [System.AggregateException])
		{$stack.Push($e.InnerException)}
	}
	return ($parts -join ': ')
}
