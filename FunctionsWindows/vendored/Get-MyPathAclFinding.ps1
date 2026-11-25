# VENDORED from CommonScripts\0.2\FunctionsWindows\Get-MyPathAclFinding.ps1 by Sync-SharedUtilities [SHA256 19C8B7063F9D95DC9633EE68C9526AAA08A12A9FDE365E7DC745E2A61C8E04CE] - DO NOT EDIT (edit the master; Deploy-Modules re-syncs).
# SILENT-OK: the only scriptblock parameter is the ReparseTagReader test hook; it runs inside Try/Catch and an unreadable tag is judged a link (fails closed). Errors from this function are returned as findings, never lost.
Function Get-MyPathAclFinding
{
	<#
		.SYNOPSIS
		Walks a path and returns every reason it is not admin-only: the item, each folder above it, links, owners and ACL entries.

		.DESCRIPTION
		The path-level core of the admin-only checks. For the item itself it applies the policy mask (Get-MyAclFinding);
		for every folder above it, the policy's AncestorMask (rights that let someone replace the item); a link
		(junction or symbolic link, judged by reparse tag so cloud placeholders are not links) on any level, a missing path and a path that is not an absolute local drive path are
		findings of their own. An empty result means the path passed. It never throws and fails closed.

		The policy is a hashtable from Get-MyAclPolicy (its keys are the parameters of Get-MyAclFinding plus AncestorMask,
		CheckLinks, AllowMissing and CheckSubfolder). AllowMissing judges a folder that does not exist yet by its nearest
		existing ancestor. CheckSubfolder also judges the immediate sub-folders of the item. No AncestorMask means the
		folders above are not looked at.

		A mapped or subst drive hides the real location above the target, and UNC paths are refused; neither is detected.

		.PARAMETER Path
		The path to check.

		.PARAMETER Policy
		A policy table. Default: Get-MyAclPolicy -Name AdminOnlyPath.

		.PARAMETER PathType
		'Any' (default), 'Leaf' (must be a file) or 'Container' (must be a folder).

		.PARAMETER ExtraTrusted
		Further SIDs to trust for this call (a test that cannot become Administrators passes the current user).

		.PARAMETER Allow
		SID -> allowed rights table, passed to Get-MyAclFinding for the item.

			.PARAMETER ReparseTagReader
			Test hook: a script block that takes a path and returns its reparse tag (0 = none, $null = unreadable). Default: a
			FindFirstFile read. A node is a link unless its tag is 0 or a cloud-files tag (0x9000X01A, OneDrive's 0x9000601A:
			a placeholder, not a link); symlink, junction, app-exec link, any unknown tag and an unreadable tag are links.

		.OUTPUTS
		[PSCustomObject[]] as Get-MyAclFinding, plus Kind 'Link', 'Missing' and 'Path'; Path names the level.
	#>
	[CmdletBinding()]
	[OutputType([PSCustomObject[]])]
	Param (
		[Parameter(Mandatory)][AllowEmptyString()][String]$Path,
		[Hashtable]$Policy,
		[ValidateSet('Any', 'Leaf', 'Container')][String]$PathType = 'Any',
		[String[]]$ExtraTrusted = @(),
		[Hashtable]$Allow = @{},
		[ScriptBlock]$ReparseTagReader
	)

	$Out = New-Object -TypeName 'System.Collections.Generic.List[Object]'
	$AddOwn = {
		Param ([String]$Kind, [String]$Detail, [String]$Where)
		$Out.Add([PSCustomObject]@{ Kind = $Kind; Sid = ''; Rights = [System.Security.AccessControl.FileSystemRights]0; Detail = $Detail; Path = $Where })
	}
	Try
	{
		If ($null -eq $Policy) { $Policy = Get-MyAclPolicy -Name AdminOnlyPath }
		If ([String]::IsNullOrWhiteSpace($Path) -or $Path -notmatch '^[A-Za-z]:\\') { & $AddOwn 'Path' 'the path is not an absolute path on a local drive' $Path; Return $Out.ToArray() }
		$Full = [System.IO.Path]::GetFullPath($Path)
		If ($Full.Length -gt 3) { $Full = $Full.TrimEnd('\') }
		$Trusted = @(Get-MyTrustedSid -Extra $ExtraTrusted)

		# The keys that belong to the per-ACL core.
		$Core = @{}
		ForEach ($Key in 'Mask', 'Scope', 'OwnerPolicy', 'RequireProtected', 'RequireFullControl', 'FolderOnlyRight', 'ClosedWorld', 'OnlySid')
		{ If ($Policy.ContainsKey($Key)) { $Core[$Key] = $Policy[$Key] } }

		$Target = $Full
		If (-not (Test-Path -LiteralPath $Full))
		{
			If ($PathType -eq 'Leaf' -or -not $Policy['AllowMissing']) { & $AddOwn 'Missing' 'the path does not exist' $Full; Return $Out.ToArray() }
			While ($Target -and -not (Test-Path -LiteralPath $Target -PathType Container)) { $Target = Split-Path -Path $Target -Parent }
			If (-not $Target) { & $AddOwn 'Missing' 'no existing folder above the path' $Full; Return $Out.ToArray() }
		}
		ElseIf ($PathType -eq 'Leaf' -and -not (Test-Path -LiteralPath $Full -PathType Leaf)) { & $AddOwn 'Path' 'the path is a folder, not a file' $Full; Return $Out.ToArray() }
		ElseIf ($PathType -eq 'Container' -and -not (Test-Path -LiteralPath $Full -PathType Container)) { & $AddOwn 'Path' 'the path is a file, not a folder' $Full; Return $Out.ToArray() }

		# Link judgement is by reparse TAG, not the ReparsePoint attribute: every OneDrive / cloud-files placeholder carries the attribute.
		# Only tag 0 and the cloud-files tags (0x9000X01A, OneDrive 0x9000601A) are plain; symlink, junction, app-exec link and any unknown tag are links.
		$IsPlainTag = {
			Param ($Tag)
			$Value = [Int64]$Tag
			If ($Value -eq 0) { Return $true }
			Return (($Value -band 4294905855) -eq 2415919130)
		}
		# Returns the tag (0 = not a reparse point) or $null when it cannot be read; FindFirstFile reports it the same way on 5.1 and 7.
		$ReadTag = $ReparseTagReader
		If ($null -eq $ReadTag)
		{
			$ReadTag = {
				Param ([String]$LiteralPath)
				If (-not ('MyAclCheckNative.ReparseTag' -as [Type]))
				{
					Add-Type -Namespace MyAclCheckNative -Name ReparseTag -ErrorAction Stop -MemberDefinition @'
[StructLayout(LayoutKind.Sequential)]
public struct FileTimeValue { public uint Low; public uint High; }
[StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
public struct FindData
{
	public uint Attributes;
	public FileTimeValue Created;
	public FileTimeValue Accessed;
	public FileTimeValue Written;
	public uint SizeHigh;
	public uint SizeLow;
	public uint Reserved0;
	public uint Reserved1;
	[MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)] public string FileName;
	[MarshalAs(UnmanagedType.ByValTStr, SizeConst = 14)] public string AlternateName;
}
[DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
static extern IntPtr FindFirstFileW(string fileName, out FindData data);
[DllImport("kernel32.dll", SetLastError = true)]
static extern bool FindClose(IntPtr handle);
// -1 = could not be read, 0 = not a reparse point, otherwise the reparse tag.
public static long GetTag(string path)
{
	FindData data;
	IntPtr handle = FindFirstFileW(path, out data);
	if (handle == new IntPtr(-1)) { return -1; }
	FindClose(handle);
	if ((data.Attributes & 0x400) == 0) { return 0; }
	return (long)data.Reserved0;
}
'@
				}
				$Raw = [MyAclCheckNative.ReparseTag]::GetTag($LiteralPath)
				If ($Raw -lt 0) { Return $null }
				Return [Int64]$Raw
			}
		}

		# Checks one level; $Settings is the core parameter table for it.
		$CheckNode = {
			Param ($Node, [Hashtable]$Settings, [Hashtable]$AllowTable)
			$Where = [String]$Node.FullName
			If ($Policy['CheckLinks'] -and ($Node.Attributes -band [System.IO.FileAttributes]::ReparsePoint))
			{
				$Tag = $null
				Try { $Tag = & $ReadTag $Where } Catch { $Tag = $null }
				If ($null -eq $Tag) { & $AddOwn 'Link' 'is treated as a link (its reparse tag could not be read)' $Where }
				ElseIf (-not (& $IsPlainTag $Tag)) { & $AddOwn 'Link' 'is a link (junction or symbolic link)' $Where }
			}
			$NodeAcl = $null
			Try { $NodeAcl = Get-Acl -LiteralPath $Where -ErrorAction Stop }
			Catch { & $AddOwn 'Error' ('the ACL could not be read: {0}' -f $_.Exception.Message) $Where; Return }
			ForEach ($Item in @(Get-MyAclFinding -Acl $NodeAcl @Settings -Trusted $Trusted -Allow $AllowTable -Label $Where)) { $Out.Add($Item) }
		}

		$Node = Get-Item -LiteralPath $Target -Force
		& $CheckNode $Node $Core $Allow

		If ($Policy['CheckSubfolder'] -and ($Node -is [System.IO.DirectoryInfo]))
		{
			Try
			{
				ForEach ($Sub in @(Get-ChildItem -LiteralPath $Target -Directory -Force -ErrorAction Stop)) { & $CheckNode $Sub $Core $Allow }
			}
			# SILENT-OK: not silent - AddOwn records an Error finding in the returned result (the checker does not see a call through a scriptblock variable).
			Catch { & $AddOwn 'Error' ('the sub-folders could not be listed: {0}' -f $_.Exception.Message) $Target }
		}

		If ($Policy.ContainsKey('AncestorMask') -and [Int32]$Policy['AncestorMask'] -ne 0)
		{
			$Above = @{ Mask = $Policy['AncestorMask']; Scope = 'Self' }
			If ($Policy.ContainsKey('OwnerPolicy')) { $Above['OwnerPolicy'] = $Policy['OwnerPolicy'] }
			$Up = $null
			If ($Node -is [System.IO.DirectoryInfo]) { $Up = $Node.Parent } Else { $Up = $Node.Directory }
			While ($Up)
			{
				& $CheckNode $Up $Above @{}
				$Up = $Up.Parent
			}
		}
		Return $Out.ToArray()
	}
	Catch
	{
		& $AddOwn 'Error' ('the path could not be checked: {0}' -f $_.Exception.Message) $Path
		Return $Out.ToArray()
	}
}
