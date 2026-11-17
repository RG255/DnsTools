function Test-AdminOnlyPath
{
	<#
		.SYNOPSIS
		Returns $true when only administrators (SYSTEM, Administrators, TrustedInstaller) can change a file.

		.DESCRIPTION
		Internal check used before a file is run elevated. The file and every folder above it must be owned by a
		trusted account, must not be a link (reparse point), and must grant no change right to anyone else: on the
		file, write, append, delete, change-permissions or take-ownership; on a folder, delete-children, delete,
		change-permissions or take-ownership. Rights that only apply to new child items are ignored. Any doubt or
		error returns $false.

		.PARAMETER Path
		Full path of an existing file.

		.EXAMPLE
		Test-AdminOnlyPath -Path 'C:\Program Files\PowerShell\Modules\DnsTools\0.8\Helpers\Update-RootHintsBaseline.ps1'
		Returns $true for a normal deployed copy and $false for a copy under a folder that standard users can write to.
	#>
	[CmdletBinding()]
	[OutputType([bool])]
	param(
		[Parameter(Mandatory)]
		[string]$Path
	)

	If (1 -band ($env:MyFunctionTraceEnabled -as [Int])) { Write-MyFunctionTrace }

	try
	{
		if (-not [System.IO.Path]::IsPathRooted($Path) -or -not (Test-Path -LiteralPath $Path -PathType Leaf))
		{return $false}

		$trustedExact = @('S-1-5-18', 'S-1-5-32-544', 'S-1-3-0')
		$trustedInstaller = 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'
		$fileMask = [System.Security.AccessControl.FileSystemRights]'WriteData, AppendData, Delete, ChangePermissions, TakeOwnership'
		$dirMask = [System.Security.AccessControl.FileSystemRights]'DeleteSubdirectoriesAndFiles, Delete, ChangePermissions, TakeOwnership'
		$sidType = [System.Security.Principal.SecurityIdentifier]

		$item = Get-Item -LiteralPath $Path -Force
		$chain = New-Object -TypeName System.Collections.Generic.List[object]
		$chain.Add($item)
		$dir = $item.Directory
		while ($dir)
		{
			$chain.Add($dir)
			$dir = $dir.Parent
		}

		foreach ($node in $chain)
		{
			if ($node.Attributes -band [System.IO.FileAttributes]::ReparsePoint)
			{return $false}

			$isDir = ($node -is [System.IO.DirectoryInfo])
			$mask = if ($isDir) {$dirMask} else {$fileMask}
			$acl = Get-Acl -LiteralPath $node.FullName
			$owner = $acl.GetOwner($sidType).Value
			if ($owner -notin $trustedExact -and $owner -ne $trustedInstaller)
			{return $false}

			foreach ($rule in $acl.GetAccessRules($true, $true, $sidType))
			{
				if ($rule.AccessControlType -ne [System.Security.AccessControl.AccessControlType]::Allow)
				{continue}
				if ($isDir -and ($rule.PropagationFlags -band [System.Security.AccessControl.PropagationFlags]::InheritOnly))
				{continue}
				if (($rule.FileSystemRights -band $mask) -eq 0)
				{continue}
				$sid = $rule.IdentityReference.Value
				if ($sid -notin $trustedExact -and $sid -ne $trustedInstaller)
				{return $false}
			}
		}
		return $true
	}
	catch
	{
		Write-MyCatchAudit -Source 'Test-AdminOnlyPath: could not read the permissions - treating the path as NOT admin-only' -ErrorRecord $_
		return $false
	}
}
