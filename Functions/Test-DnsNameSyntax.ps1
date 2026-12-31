function Test-DnsNameSyntax
{
	<#
		.SYNOPSIS
		Validates DNS name syntax, returning a structured pass/fail result instead of throwing.

		.DESCRIPTION
		Lets Resolve-DnsIterative report an invalid name as a Status object instead of a thrown
		ParameterBindingException.

		A typed name must: be non-empty; be at most 255 characters; have labels of 1 to 63 characters (no empty label, so
		no leading, trailing or doubled dot); and use only letters, digits, underscore and slash in a label (_sip, _dmarc,
		the 0/25 label of a classless reverse zone), with a hyphen allowed only inside the label.

		With -FromReply the name came from a DNS reply, so only the limits of DNS itself are checked: every label 1 to
		63 bytes and 255 bytes on the wire, counted on the split labels so an escaped dot stays inside its label.

		Does NOT auto-convert an internationalized (raw Unicode) name to punycode - a caller with an IDN must encode it
		themselves first (e.g. 'xn--caf-dma.com', not 'café.com').
		.PARAMETER Name
		The DNS name to validate. A single trailing dot (the root label) is permitted and ignored.

		.PARAMETER FromReply
		The name came from a DNS reply: check only what DNS itself demands.

		.OUTPUTS
		[PSCustomObject] with IsValid ([bool]) and Reason and Message ([string], both the same, empty when IsValid is $true).

		.EXAMPLE
		Test-DnsNameSyntax -Name 'www.example.com'
		IsValid = $true

		.EXAMPLE
		Test-DnsNameSyntax -Name 'www..example.com'
		IsValid = $false, Reason describing the empty label
	#>
	[CmdletBinding()]
	[OutputType([PSCustomObject])]
	Param (
		[Parameter(Mandatory)]
		[AllowEmptyString()]
		[string]$Name,

		# The name came from a DNS reply (referral, alias, zone name), not from the user: only the limits DNS itself sets are checked.
		[switch]$FromReply
	)

	If (1 -band ($env:MyFunctionTraceEnabled -as [Int])) { Write-MyFunctionTrace }

	$Private:Fail = {
		param([string]$Text)
		[PSCustomObject]@{ IsValid = $false; Reason = $Text; Message = $Text }
	}

	$Private:Trimmed = $Name.TrimEnd('.')

	if ($FromReply) {
		# Labels are counted on the split name (an escaped dot stays inside its label) as wire bytes: 1 to 63 each, 255 in all.
		$Private:Wire = 1
		foreach ($Private:Label in [DnsBinaryWriter]::SplitName($Name)) {
			$Private:Len = ([DnsBinaryWriter]::LabelBytes([string]$Private:Label)).Length
			if ($Private:Len -lt 1 -or $Private:Len -gt 63) {
				return (& $Private:Fail "DNS name '$Name' has a label of $($Private:Len) bytes; a label must be 1 to 63 bytes.")
			}
			$Private:Wire += $Private:Len + 1
		}
		if ($Private:Wire -gt 255) {
			return (& $Private:Fail "DNS name '$Name' is $($Private:Wire) bytes long on the wire; the limit is 255.")
		}
		return [PSCustomObject]@{ IsValid = $true; Reason = ''; Message = '' }
	}

	if ([string]::IsNullOrEmpty($Private:Trimmed)) {
		return (& $Private:Fail 'DNS name cannot be empty.')
	}
	if ($Name.Length -gt 255) {
		return (& $Private:Fail "DNS name '$Name' exceeds the 255-character total length limit ($($Name.Length) characters).")
	}

	foreach ($Private:Label in ($Private:Trimmed -split '\.')) {
		if ($Private:Label.Length -eq 0) {
			return (& $Private:Fail "DNS name '$Name' contains an empty label (a leading, trailing, or consecutive dot).")
		}
		if ($Private:Label.Length -gt 63) {
			return (& $Private:Fail "DNS name '$Name' has a label ('$($Private:Label)') longer than 63 characters ($($Private:Label.Length) characters).")
		}

		# Letters, digits, underscore and slash anywhere (_sip, _dmarc, 0/25 classless reverse zones); a hyphen only inside the label.
		if ($Private:Label -notmatch '^[a-zA-Z0-9_/]([a-zA-Z0-9_/\-]*[a-zA-Z0-9_/])?$') {
			return (& $Private:Fail "DNS name '$Name' has an invalid label ('$($Private:Label)') - labels may use letters, digits, underscore and slash, with hyphens only inside the label (never leading/trailing).")
		}
	}

	return [PSCustomObject]@{ IsValid = $true; Reason = ''; Message = '' }
}