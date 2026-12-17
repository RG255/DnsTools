# Tests/48-ParserFuzz.Tests.ps1
# Short fixed-seed run of Invoke-ParserFuzz.ps1: every mutated packet ends in a parsed result or a deliberate parser
# exception. It runs in a child process with a time limit, so a parser loop fails the test instead of hanging the suite.

Describe 'Packet parser mutation run' {

	It 'ends every mutated packet cleanly, in bounded time' {
		$script = Join-Path $PSScriptRoot 'Invoke-ParserFuzz.ps1'
		$out = Join-Path $TestDrive 'fuzz.out'
		$err = Join-Path $TestDrive 'fuzz.err'
		$last = Join-Path $TestDrive 'fuzz.last'
		$hostExe = (Get-Process -Id $PID).Path
		$arguments = '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', "`"$script`"", '-Seed', '1', '-Iterations', '1500', '-LastInputFile', "`"$last`""
		$process = Start-Process -FilePath $hostExe -ArgumentList $arguments -PassThru -NoNewWindow -RedirectStandardOutput $out -RedirectStandardError $err
		# Without the handle being read first, ExitCode is empty after WaitForExit on Windows PowerShell.
		$null = $process.Handle
		$finished = $process.WaitForExit(180000)
		if (-not $finished) { $process.Kill() }
		$finished | Should -BeTrue -Because "the run must end; last input: $(Get-Content -LiteralPath $last -ErrorAction SilentlyContinue)"
		$report = @(Get-Content -LiteralPath $out, $err)
		$process.ExitCode | Should -Be 0 -Because ($report -join "`n")
		$report[0] | Should -Match 'iterations=1500 parsed=[1-9]\d* rejected=[1-9]\d* unexpected=0'
	}
}
