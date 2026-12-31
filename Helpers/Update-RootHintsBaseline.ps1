<#
	.SYNOPSIS
	Fetches named.root over HTTPS, validates it and writes it over the shipped root-hints baseline.

	.DESCRIPTION
	Run elevated by Update-DnsRootHintsFile, from the admin-only (deployed) module folder. It takes no
	arguments and no input from the caller: it downloads the list itself, validates every name and address,
	and writes Helpers\RootHints-Cache.xml next to itself (plus the other edition's copy when present).
	Nothing is written unless the list and every target pass their checks.

	Exit code: 0 written, 2 download failed, 3 validation or write failed. A failure is also appended to
	RootHints-Update.log beside the baseline.

	Dot-sourcing this file only defines the functions (used by the tests).
#>
[CmdletBinding()]
param()

# Same parse as Helpers\Get-RootHints.ps1, so a saved baseline compares equal to a live fetch (host names keep its trailing-dot form).
# never traced: standalone elevated helper script, Write-MyFunctionTrace is not available.
function ConvertFrom-RootHintsText
{
	[CmdletBinding()]
	[OutputType([pscustomobject])]
	param(
		[Parameter(Mandatory)]
		[AllowEmptyString()]
		[string]$Text
	)

	$servers = New-Object -TypeName System.Collections.Generic.List[object]
	$map = @{}
	foreach ($raw in ($Text -split "`n"))
	{
		$line = $raw.Trim()
		if ($line -eq '' -or $line -match '^\s*;')
		{continue}

		if ($line -match '^\.\s+\d+\s+NS\s+([A-Za-z0-9\.\-]+)\.?$')
		{
			$hn = $Matches[1].ToUpper() + '.'
			$entry = [ordered]@{Name = '.'; HostName = $hn; IPv4 = $null; IPv6 = $null}
			$servers.Add($entry)
			$map[$hn] = $entry
			continue
		}
		if ($line -match '^([A-Za-z0-9\.\-]+)\.?\s+\d+\s+A\s+([0-9\.]+)$')
		{
			$hn = $Matches[1].ToUpper() + '.'
			if ($map.ContainsKey($hn))
			{$map[$hn].IPv4 = $Matches[2]}
			continue
		}
		if ($line -match '^([A-Za-z0-9\.\-]+)\.?\s+\d+\s+AAAA\s+([0-9A-Fa-f:]+)$')
		{
			$hn = $Matches[1].ToUpper() + '.'
			if ($map.ContainsKey($hn))
			{$map[$hn].IPv6 = $Matches[2]}
			continue
		}
	}

	$addresses = New-Object -TypeName System.Collections.Generic.List[string]
	foreach ($s in $servers)
	{
		if ($s.HostName.Length -gt 255 -or $s.HostName -notmatch '^[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)*\.{1,2}$')
		{throw ('root server name is not valid: [{0}]' -f $s.HostName)}
		foreach ($f in @(@('IPv4', 'InterNetwork'), @('IPv6', 'InterNetworkV6')))
		{
			$value = [string]$s[$f[0]]
			if (-not $value)
			{continue}
			$ip = $null
			if (($f[0] -eq 'IPv4' -and $value -notmatch '^\d{1,3}(\.\d{1,3}){3}$') -or -not [System.Net.IPAddress]::TryParse($value, [ref]$ip) -or [string]$ip.AddressFamily -ne $f[1])
			{throw ('root server address is not valid: [{0}]' -f $value)}
			$addresses.Add($value)
		}
	}
	# A real root list has 13 servers; far fewer means a truncated or wrong download.
	if ($servers.Count -lt 10 -or $addresses.Count -lt 10)
	{throw ('root list is too short ({0} servers, {1} addresses)' -f $servers.Count, $addresses.Count)}

	return [pscustomobject]@{
		RootServers         = $servers.ToArray()
		RootServerAddresses = $addresses.ToArray()
		CachedDate          = (Get-Date)
	}
}

# The baseline file next to this script's Helpers folder, plus the other edition's copy when its Helpers folder exists.
# never traced: standalone elevated helper script, Write-MyFunctionTrace is not available.
function Get-RootHintsBaselineTarget
{
	[CmdletBinding()]
	[OutputType([string[]])]
	param(
		[Parameter(Mandatory)]
		[string]$HelpersPath
	)

	$modRoot = Split-Path -Path $HelpersPath -Parent
	$targets = New-Object -TypeName System.Collections.Generic.List[string]
	$targets.Add((Join-Path -Path $HelpersPath -ChildPath 'RootHints-Cache.xml'))
	$sibRoot = $null
	if ($modRoot -match '\\PowerShell\\Modules\\')
	{$sibRoot = $modRoot -replace '\\PowerShell\\Modules\\', '\WindowsPowerShell\Modules\'}
	elseif ($modRoot -match '\\WindowsPowerShell\\Modules\\')
	{$sibRoot = $modRoot -replace '\\WindowsPowerShell\\Modules\\', '\PowerShell\Modules\'}
	if ($sibRoot -and (Test-Path -LiteralPath (Join-Path -Path $sibRoot -ChildPath 'Helpers')))
	{$targets.Add((Join-Path -Path $sibRoot -ChildPath 'Helpers\RootHints-Cache.xml'))}
	return $targets.ToArray()
}

# The reparse tag of a file or folder (0 = not a reparse point), or $null when it cannot be read. FindFirstFile reports
# the tag the same way on 5.1 and 7.
# never traced: standalone elevated helper script, Write-MyFunctionTrace is not available.
function Get-RootHintsReparseTag
{
	[CmdletBinding()]
	[OutputType([Int64])]
	param(
		[Parameter(Mandatory)]
		[string]$LiteralPath
	)

	try
	{
		if (-not ('RootHintsNative.ReparseTag' -as [type]))
		{
			Add-Type -Namespace RootHintsNative -Name ReparseTag -ErrorAction Stop -MemberDefinition @'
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
		$tag = [RootHintsNative.ReparseTag]::GetTag($LiteralPath)
		if ($tag -lt 0)
		{return $null}
		return [Int64]$tag
	}
	catch
	{return $null}
}

# True when a reparse tag must be treated as a link. Fails safe: only tag 0 and the cloud-files tags are plain files;
# an unreadable tag ($null) and any unrecognised tag count as a link.
# never traced: standalone elevated helper script, Write-MyFunctionTrace is not available.
function Test-RootHintsLinkTag
{
	[CmdletBinding()]
	[OutputType([bool])]
	param(
		[AllowNull()]
		$Tag
	)

	if ($null -eq $Tag)
	{return $true}
	$value = [Int64]$Tag
	if ($value -eq 0)
	{return $false}
	# 0x9000X01A = IO_REPARSE_TAG_CLOUD and _CLOUD_1 .. _CLOUD_F (OneDrive Files On-Demand is 0x9000601A): a placeholder, not a link.
	if (($value -band 4294905855) -eq 2415919130)
	{return $false}
	# Everything else, including 0xA000000C symlink, 0xA0000003 junction and 0x8000001B app-exec link, is a link.
	return $true
}

# True when the item is a link (symlink, junction or any unrecognised reparse point). A reparse point that is only a cloud placeholder is not.
# never traced: standalone elevated helper script, Write-MyFunctionTrace is not available.
function Test-RootHintsLink
{
	[CmdletBinding()]
	[OutputType([bool])]
	param(
		[Parameter(Mandatory)]
		[System.IO.FileSystemInfo]$Item
	)

	if (-not ($Item.Attributes -band [System.IO.FileAttributes]::ReparsePoint))
	{return $false}
	return (Test-RootHintsLinkTag -Tag (Get-RootHintsReparseTag -LiteralPath $Item.FullName))
}

# Throws unless the path is a Helpers\RootHints-Cache.xml whose folder and file (when it exists) are not links.
# never traced: standalone elevated helper script, Write-MyFunctionTrace is not available.
function Assert-RootHintsBaselineTarget
{
	[CmdletBinding()]
	param(
		[Parameter(Mandatory)]
		[string]$Path
	)

	if (-not [System.IO.Path]::IsPathRooted($Path) -or $Path -match '(^|\\)\.\.(\\|$)' -or $Path -notmatch '\\Helpers\\RootHints-Cache\.xml$')
	{throw ('target is not a root-hints baseline path: [{0}]' -f $Path)}

	$dir = Get-Item -LiteralPath ([System.IO.Path]::GetDirectoryName($Path)) -Force
	if (-not $dir.PSIsContainer -or (Test-RootHintsLink -Item $dir))
	{throw ('target folder is not a plain folder: [{0}]' -f $dir.FullName)}
	if ((Test-Path -LiteralPath $Path) -and (Test-RootHintsLink -Item (Get-Item -LiteralPath $Path -Force)))
	{throw ('target file is a link: [{0}]' -f $Path)}
}

# The window is hidden when run elevated, so a failure is also appended to a log beside the baseline.
# never traced: standalone elevated helper script, Write-MyFunctionTrace is not available.
function Write-RootHintsUpdateLog
{
	[CmdletBinding()]
	param(
		[Parameter(Mandatory)]
		[string]$HelpersPath,

		[Parameter(Mandatory)]
		[string]$Message
	)

	Write-Warning -Message $Message
	Add-Content -LiteralPath (Join-Path -Path $HelpersPath -ChildPath 'RootHints-Update.log') -Value ('{0} {1}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Message) -ErrorAction Stop
}

# Validates the downloaded text, checks every target, then writes. Returns the exit code (0 written, 3 refused or failed).
# never traced: standalone elevated helper script, Write-MyFunctionTrace is not available.
function Invoke-RootHintsBaselineUpdate
{
	[CmdletBinding()]
	[OutputType([int])]
	param(
		[Parameter(Mandatory)]
		[string]$HelpersPath,

		[Parameter(Mandatory)]
		[AllowEmptyString()]
		[string]$Text
	)

	$ErrorActionPreference = 'Stop'
	try
	{
		$hints = ConvertFrom-RootHintsText -Text $Text
		$targets = Get-RootHintsBaselineTarget -HelpersPath $HelpersPath
		foreach ($t in $targets)
		{Assert-RootHintsBaselineTarget -Path $t}
		foreach ($t in $targets)
		{Export-Clixml -InputObject $hints -LiteralPath $t -Force}
		return 0
	}
	catch
	{
		Write-RootHintsUpdateLog -HelpersPath $HelpersPath -Message ('Root hints baseline not written: {0}' -f $_.Exception.Message)
		return 3
	}
}

# Downloads named.root, then hands it to Invoke-RootHintsBaselineUpdate. Returns the exit code (2 download failed).
# never traced: standalone elevated helper script, Write-MyFunctionTrace is not available.
function Invoke-RootHintsBaselineMain
{
	[CmdletBinding()]
	[OutputType([int])]
	param(
		[Parameter(Mandatory)]
		[string]$HelpersPath
	)

	$ErrorActionPreference = 'Stop'
	try
	{
		# Content is text or bytes, depending on the type the web server gives; this reads both.
		$text = -join [char[]](Invoke-WebRequest -Uri 'https://www.internic.net/domain/named.root' -UseBasicParsing -TimeoutSec 30).Content
	}
	catch
	{
		Write-RootHintsUpdateLog -HelpersPath $HelpersPath -Message ('Could not download named.root: {0}' -f $_.Exception.Message)
		return 2
	}
	return (Invoke-RootHintsBaselineUpdate -HelpersPath $HelpersPath -Text $text)
}

if ($MyInvocation.InvocationName -ne '.')
{exit (Invoke-RootHintsBaselineMain -HelpersPath $PSScriptRoot)}
