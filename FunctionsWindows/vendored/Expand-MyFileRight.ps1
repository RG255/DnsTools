# VENDORED from CommonScripts\0.2\FunctionsWindows\Expand-MyFileRight.ps1 by Sync-SharedUtilities [SHA256 5E8FD2ADB97280970F86B94B5EED5DC48B1F587FB3E0F5339FCA8E6D23D536D5] - DO NOT EDIT (edit the master; Deploy-Modules re-syncs).
Function Expand-MyFileRight
{
	<#
		.SYNOPSIS
		Turns the raw access mask of an ACE into specific file-system rights, expanding the generic bits.

		.DESCRIPTION
		An ACE can carry GenericAll / GenericRead / GenericWrite / GenericExecute (CREATOR OWNER entries usually do).
		A bit test of such a value against the specific write rights finds nothing, so the generic bits are replaced by
		the specific rights they stand for before any mask is applied. The input is read as the unsigned 32-bit mask
		(an Int32 holding GenericRead is negative).

		.PARAMETER Value
		The raw mask: a [FileSystemRights] or a number.

		.OUTPUTS
		[System.Security.AccessControl.FileSystemRights]
	#>
	[CmdletBinding()]
	[OutputType([System.Security.AccessControl.FileSystemRights])]
	Param ([Parameter(Mandatory)][Int64]$Value)

	Try
	{
		$Bits = $Value -band 4294967295
		$Out = $Bits -band 2097151
		If ($Bits -band 2147483648) { $Out = $Out -bor 1179785 }
		If ($Bits -band 1073741824) { $Out = $Out -bor 1179926 }
		If ($Bits -band 536870912) { $Out = $Out -bor 1179808 }
		If ($Bits -band 268435456) { $Out = $Out -bor 2032127 }
		Return [Enum]::ToObject([System.Security.AccessControl.FileSystemRights], [Int32]$Out)
	}
	Catch { Throw ('Expand-MyFileRight: {0}' -f $_.Exception.Message) }
}
