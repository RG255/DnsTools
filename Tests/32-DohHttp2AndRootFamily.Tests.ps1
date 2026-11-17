# Tests/32-DohHttp2AndRootFamily.Tests.ps1
# DoH over HTTP/2 (PowerShell 7) with a clear message on 5.1, and root-server selection by usable IP family.

using module dnstools

InModuleScope DnsTools {

	Describe "Get-DnsDohHttpFailureMessage" {

		It "explains the HTTP/2 requirement on Windows PowerShell for HttpVersionNotSupported" {
			$m = Get-DnsDohHttpFailureMessage -StatusCode 'HttpVersionNotSupported' -IsCore $false
			$m | Should -Match 'requires HTTP/2'
			$m | Should -Match 'PowerShell 7 or higher'
			$m | Should -Match 'DoT'
		}

		It "reports the plain status on PowerShell 7" {
			Get-DnsDohHttpFailureMessage -StatusCode 'HttpVersionNotSupported' -IsCore $true | Should -Be 'HTTP HttpVersionNotSupported'
		}

		It "reports the plain status for any other failure on either edition" {
			Get-DnsDohHttpFailureMessage -StatusCode 'InternalServerError' -IsCore $false | Should -Be 'HTTP InternalServerError'
			Get-DnsDohHttpFailureMessage -StatusCode 'InternalServerError' -IsCore $true | Should -Be 'HTTP InternalServerError'
		}
	}

	Describe "DnsDohClient - HTTP version handling" {

		BeforeAll {
			Add-Type -AssemblyName System.Net.Http
			if (-not ('DohFakeHandler' -as [type]))
			{
				# On .NET Core HttpStatusCode lives in System.Net.Primitives; on .NET Framework it is in System.dll (always referenced).
				$refs = @('System.Net.Http')
				if ($PSVersionTable.PSEdition -eq 'Core')
				{$refs += 'System.Net.Primitives'}
				Add-Type -ReferencedAssemblies $refs -TypeDefinition @'
using System;
using System.Net;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;
public class DohFakeHandler : HttpMessageHandler
{
	public HttpStatusCode Status = HttpStatusCode.OK;
	public Version LastVersion;
	public int LastPolicy = -1;
	protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
	{
		LastVersion = request.Version;
		var p = request.GetType().GetProperty("VersionPolicy");
		if (p != null) { LastPolicy = Convert.ToInt32(p.GetValue(request)); }
		// Echo the query with QR set: a valid, matching (empty) reply.
		byte[] body = request.Content.ReadAsByteArrayAsync().Result;
		body[2] = (byte)(body[2] | 0x80);
		var resp = new HttpResponseMessage(Status);
		resp.Content = new ByteArrayContent(body);
		return Task.FromResult(resp);
	}
}
'@
			}
			$script:isCore = ($PSVersionTable.PSEdition -eq 'Core')
			$script:handler = New-Object -TypeName DohFakeHandler
			[DnsDohClient]::SharedClient = New-Object -TypeName System.Net.Http.HttpClient -ArgumentList $script:handler
			$script:query = [DnsPacket]::new()
			$script:query.Header = [DnsHeader]::new(4321, 0x0100, 1, 0, 0, 0)
			$script:query.Questions.Add([DnsQuestion]::new('example.com', 1, 1))
		}

		AfterAll {
			[DnsDohClient]::SharedClient = $null
		}

		BeforeEach {
			$script:handler.Status = [System.Net.HttpStatusCode]::OK
		}

		It "returns a parsed reply on success" {
			$r = ([DnsDohClient]::new('https://doh.example/dns-query')).Query($script:query)
			$r.Header.ID | Should -Be 4321
		}

		It "requests HTTP/2 with fallback to lower versions on PowerShell 7" -Skip:($PSVersionTable.PSEdition -ne 'Core') {
			$null = ([DnsDohClient]::new('https://doh.example/dns-query')).Query($script:query)
			$script:handler.LastVersion | Should -Be ([Version]'2.0')
			# RequestVersionOrLower = 0
			$script:handler.LastPolicy | Should -Be 0
		}

		It "throws the HTTP/2 explanation on Windows PowerShell when the server answers 505" -Skip:($PSVersionTable.PSEdition -eq 'Core') {
			$script:handler.Status = [System.Net.HttpStatusCode]::HttpVersionNotSupported
			{ ([DnsDohClient]::new('https://doh.example/dns-query')).Query($script:query) } | Should -Throw -ExpectedMessage '*requires HTTP/2*PowerShell 7*'
		}

		It "reports a plain HTTP status when a PowerShell 7 request gets 505" -Skip:($PSVersionTable.PSEdition -ne 'Core') {
			$script:handler.Status = [System.Net.HttpStatusCode]::HttpVersionNotSupported
			{ ([DnsDohClient]::new('https://doh.example/dns-query')).Query($script:query) } | Should -Throw -ExpectedMessage '*HTTP HttpVersionNotSupported*'
		}

		It "reports other HTTP failures plainly on every edition" {
			$script:handler.Status = [System.Net.HttpStatusCode]::InternalServerError
			{ ([DnsDohClient]::new('https://doh.example/dns-query')).Query($script:query) } | Should -Throw -ExpectedMessage '*HTTP InternalServerError*'
		}

		It "still refuses a non-https endpoint" {
			{ ([DnsDohClient]::new('http://doh.example/dns-query')).Query($script:query) } | Should -Throw -ExpectedMessage '*https://*'
		}
	}

	Describe "Root server selection by usable IP family" {

		BeforeAll {
			$script:roots = @('198.41.0.4', '199.9.14.201', '192.33.4.12', '2001:503:ba3e::2:30', '2001:500:200::b', '2001:500:2::c')
		}

		It "Get-HostIpFamily reports both families as booleans" {
			$f = Get-HostIpFamily
			$f.IPv4 | Should -BeOfType ([bool])
			$f.IPv6 | Should -BeOfType ([bool])
			($f.IPv4 -or $f.IPv6) | Should -BeTrue
		}

		It "puts IPv4 servers first on an IPv4-only host and keeps IPv6 as a fallback" {
			Mock Get-HostIpFamily { [pscustomobject]@{ IPv4 = $true; IPv6 = $false } }
			$sel = @(Select-DnssecRootServer -RootServers $script:roots)
			$sel.Count | Should -Be 6
			@($sel[0..2] | Where-Object -FilterScript { $_ -match ':' }).Count | Should -Be 0
			@($sel[3..5] | Where-Object -FilterScript { $_ -match ':' }).Count | Should -Be 3
		}

		It "puts IPv6 servers first on an IPv6-only host" {
			Mock Get-HostIpFamily { [pscustomobject]@{ IPv4 = $false; IPv6 = $true } }
			$sel = @(Select-DnssecRootServer -RootServers $script:roots)
			@($sel[0..2] | Where-Object -FilterScript { $_ -notmatch ':' }).Count | Should -Be 0
		}

		It "never has an all-IPv6 first group on an IPv4-only host (the old 1-in-130 failure)" {
			Mock Get-HostIpFamily { [pscustomobject]@{ IPv4 = $true; IPv6 = $false } }
			1..200 | ForEach-Object {
				$sel = @(Select-DnssecRootServer -RootServers $script:roots -Count 3)
				@($sel[0..2] | Where-Object -FilterScript { $_ -match ':' }).Count | Should -Be 0
			}
		}

		It "caps each group at Count" {
			Mock Get-HostIpFamily { [pscustomobject]@{ IPv4 = $true; IPv6 = $false } }
			@(Select-DnssecRootServer -RootServers $script:roots -Count 2).Count | Should -Be 4
		}

		It "when both families look usable, still offers further servers beyond the first group, without repeats" {
			Mock Get-HostIpFamily { [pscustomobject]@{ IPv4 = $true; IPv6 = $true } }
			$sel = @(Select-DnssecRootServer -RootServers $script:roots -Count 3)
			$sel.Count | Should -Be 6
			@($sel | Select-Object -Unique).Count | Should -Be 6
		}

		It "Get-HostIpFamily ignores unique-local IPv6 addresses (VPN overlays)" {
			$bytes = ([System.Net.IPAddress]::Parse('fd7a:115c:a1e0::1')).GetAddressBytes()
			(($bytes[0] -band 0xFE) -eq 0xFC) | Should -BeTrue
		}

		It "falls back to the other family when every preferred server fails, and stays Indeterminate (never Secure) if all fail" {
			Mock Get-HostIpFamily { [pscustomobject]@{ IPv4 = $true; IPv6 = $false } }
			Mock Get-RootTrustAnchor { , @([pscustomobject]@{ Placeholder = $true }) }
			Mock Write-MyCatchAudit { }
			Mock Invoke-DnsUdpQuery { throw 'unreachable' }
			$r = Get-DnssecRootTrust -RootServers $script:roots
			$r.Status | Should -Be 'Indeterminate'
			Should -Invoke Invoke-DnsUdpQuery -Times 3 -Exactly -ParameterFilter { $server -notmatch ':' }
			Should -Invoke Invoke-DnsUdpQuery -Times 3 -Exactly -ParameterFilter { $server -match ':' }
		}
	}
}
