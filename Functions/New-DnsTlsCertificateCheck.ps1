function New-DnsTlsCertificateCheck
{
	<#
		.SYNOPSIS
		Creates the certificate-validation helper the DoT and DoH clients plug into their TLS handshake.

		.DESCRIPTION
		Returns an object (a small compiled helper, built once per session) with two ready-made validation callbacks:
		SslCallback for a System.Net.Security.SslStream (DoT) and HttpCallback for an HttpClientHandler (DoH). A PowerShell
		script block cannot serve as the callback: the handshake of an HttpClient runs on a thread without a runspace.

		Policy, applied to both:
		- the platform's normal checks still decide first: the chain must lead to a trusted root, the name must match and the
		  certificate must be in date; any of those failing rejects the connection;
		- a certificate reported REVOKED rejects the connection;
		- when the revocation status cannot be determined (revocation server unreachable, no revocation information) the
		  connection is allowed and the recorded status is 'Unknown' with a note, unless FailOnUnknownRevocation is $true, in
		  which case it is rejected;
		- the subject, issuer and not-after date of the server certificate are recorded (Last for one connection, or per
		  host:port for DoH, where connections are reused).

		For DoT the SslStream builds the chain with online revocation checking (the checkCertificateRevocation argument) and
		hands it to SslCallback. For DoH the handler does not check revocation by itself on either edition, so HttpCallback
		builds its own chain with X509RevocationMode Online. The process-wide ServicePointManager.CheckCertificateRevocationList
		switch of Windows PowerShell 5.1 is deliberately left alone: it would change every other HTTPS request of the session.

		.OUTPUTS
		An object of type DnsToolsNative09.TlsCertificateCheck.
	#>
	[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
		Justification = 'Builds and returns an in-memory helper object; New here means constructs a value, not a system-state change.')]
	[CmdletBinding()]
	[OutputType([object])]
	param(
		# An HttpClientHandler to attach HttpCallback to as its ServerCertificateCustomValidationCallback. Throws when the
		# platform's handler has no such property, so the caller can say that revocation is not being checked.
		[object]$HttpHandler = $null
	)

	If (1 -band ($env:MyFunctionTraceEnabled -as [Int])) { Write-MyFunctionTrace }

	# The namespace changes whenever the helper's members do: a compiled type cannot be replaced in a running session.
	if (-not ('DnsToolsNative09.TlsCertificateCheck' -as [type]))
	{
		# C# 5 syntax only: Windows PowerShell 5.1 compiles this with the .NET Framework compiler.
		Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.Net.Security;
using System.Security.Cryptography.X509Certificates;

namespace DnsToolsNative09
{
	public sealed class TlsCertificateInfo
	{
		public string Subject;
		public string Issuer;
		public DateTime NotAfter;
		public string Protocol;
		public string RevocationStatus;
		public string RevocationNote;
		// Order of the handshake that produced this record, so a caller can tell a new one from a kept one.
		public long Sequence;
	}

	public sealed class TlsCertificateCheck
	{
		public bool FailOnUnknownRevocation;
		public TlsCertificateInfo Last;
		public string FailureReason;
		private readonly object sync = new object();
		private long sequence;
		private readonly Dictionary<string, TlsCertificateInfo> byHost = new Dictionary<string, TlsCertificateInfo>(StringComparer.OrdinalIgnoreCase);

		public RemoteCertificateValidationCallback SslCallback
		{
			get { return new RemoteCertificateValidationCallback(ValidateSsl); }
		}

		// Decides one handshake. statuses are the chain's status flags. Returns the revocation status text:
		// Good, Unknown, Revoked or Rejected (any other problem); accept says whether the connection may go on.
		public static string Evaluate(SslPolicyErrors errors, X509ChainStatusFlags[] statuses, bool failOnUnknown, out bool accept)
		{
			accept = false;
			if ((errors & ~SslPolicyErrors.RemoteCertificateChainErrors) != SslPolicyErrors.None)
			{
				return "Rejected";
			}
			bool revoked = false;
			bool unknown = false;
			bool other = false;
			X509ChainStatusFlags revocationOnly = X509ChainStatusFlags.Revoked | X509ChainStatusFlags.RevocationStatusUnknown | X509ChainStatusFlags.OfflineRevocation;
			if (statuses != null)
			{
				foreach (X509ChainStatusFlags s in statuses)
				{
					if ((s & X509ChainStatusFlags.Revoked) != 0) { revoked = true; }
					if ((s & (X509ChainStatusFlags.RevocationStatusUnknown | X509ChainStatusFlags.OfflineRevocation)) != 0) { unknown = true; }
					if ((s & ~revocationOnly) != X509ChainStatusFlags.NoError) { other = true; }
				}
			}
			if (revoked) { return "Revoked"; }
			if (other) { return "Rejected"; }
			if (errors == SslPolicyErrors.RemoteCertificateChainErrors && !unknown)
			{
				// A chain error with no status to explain it: not understood, so not accepted.
				return "Rejected";
			}
			if (unknown)
			{
				accept = !failOnUnknown;
				return "Unknown";
			}
			accept = true;
			return "Good";
		}

		public bool ValidateSsl(object sender, X509Certificate certificate, X509Chain chain, SslPolicyErrors errors)
		{
			return Decide(null, certificate, chain, errors, false);
		}

		// DoH: the handler's own chain is not built with revocation, so when the platform checks pass, build one that is.
		public bool ValidateHttp(object message, X509Certificate2 certificate, X509Chain chain, SslPolicyErrors errors)
		{
			string key = "";
			try
			{
				if (message != null)
				{
					System.Reflection.PropertyInfo p = message.GetType().GetProperty("RequestUri");
					Uri u = (p == null) ? null : p.GetValue(message, null) as Uri;
					if (u != null) { key = u.Authority; }
				}
			}
			catch (Exception) { key = ""; }
			return Decide(key, certificate, chain, errors, true);
		}

		private bool Decide(string key, X509Certificate certificate, X509Chain chain, SslPolicyErrors errors, bool buildOwnChain)
		{
			TlsCertificateInfo info = new TlsCertificateInfo();
			info.Subject = (certificate == null) ? "" : certificate.Subject;
			info.Issuer = (certificate == null) ? "" : certificate.Issuer;
			try
			{
				X509Certificate2 c2 = certificate as X509Certificate2;
				if (c2 == null && certificate != null) { c2 = new X509Certificate2(certificate); }
				info.NotAfter = (c2 == null) ? DateTime.MinValue : c2.NotAfter;
			}
			catch (Exception) { info.NotAfter = DateTime.MinValue; }

			X509ChainStatusFlags[] statuses = null;
			X509Chain own = null;
			try
			{
				if (buildOwnChain && errors == SslPolicyErrors.None && certificate != null)
				{
					own = new X509Chain();
					own.ChainPolicy.RevocationMode = X509RevocationMode.Online;
					own.ChainPolicy.RevocationFlag = X509RevocationFlag.ExcludeRoot;
					own.ChainPolicy.UrlRetrievalTimeout = TimeSpan.FromSeconds(5);
					// The intermediates that the server sent: without them Windows would have to download them, which can fail.
					if (chain != null)
					{
						foreach (X509ChainElement e in chain.ChainElements) { own.ChainPolicy.ExtraStore.Add(e.Certificate); }
					}
					bool built = own.Build(new X509Certificate2(certificate));
					if (!built) { errors = SslPolicyErrors.RemoteCertificateChainErrors; }
					chain = own;
				}
				if (chain != null)
				{
					List<X509ChainStatusFlags> list = new List<X509ChainStatusFlags>();
					foreach (X509ChainStatus st in chain.ChainStatus) { list.Add(st.Status); }
					statuses = list.ToArray();
				}
				bool accept;
				string status = Evaluate(errors, statuses, FailOnUnknownRevocation, out accept);
				info.RevocationStatus = status;
				if (status == "Unknown")
				{
					info.RevocationNote = accept
						? "certificate revocation status could not be determined (revocation server unreachable or no revocation information); connection allowed"
						: "certificate revocation status could not be determined and unknown status is set to fail";
				}
				if (status == "Revoked") { info.RevocationNote = "the server certificate has been revoked"; }
				if (status == "Rejected") { info.RevocationNote = "certificate not accepted: " + errors.ToString(); }
				lock (sync)
				{
					info.Sequence = ++sequence;
					Last = info;
					if (key != null && key.Length > 0) { byHost[key] = info; }
					FailureReason = accept ? null : info.RevocationNote;
				}
				return accept;
			}
			catch (Exception ex)
			{
				info.RevocationStatus = "Rejected";
				info.RevocationNote = "certificate check failed: " + ex.Message;
				lock (sync)
				{
					info.Sequence = ++sequence;
					Last = info;
					if (key != null && key.Length > 0) { byHost[key] = info; }
					FailureReason = info.RevocationNote;
				}
				return false;
			}
			finally
			{
				if (own != null) { own.Dispose(); }
			}
		}

		public TlsCertificateInfo GetInfo(string key)
		{
			lock (sync)
			{
				TlsCertificateInfo info;
				if (key != null && byHost.TryGetValue(key, out info)) { return info; }
				return null;
			}
		}

		public long Sequence
		{
			get { lock (sync) { return sequence; } }
		}
	}
}
'@
	}

	$check = New-Object -TypeName DnsToolsNative09.TlsCertificateCheck

	if ($null -ne $HttpHandler)
	{
		# The first argument of ValidateHttp is the request message; its parameter type is object so that no reference to
		# System.Net.Http is needed in the helper. Delegate.CreateDelegate accepts that wider parameter type.
		Add-Type -AssemblyName System.Net.Http
		$callbackType = 'System.Func`5[System.Net.Http.HttpRequestMessage,System.Security.Cryptography.X509Certificates.X509Certificate2,System.Security.Cryptography.X509Certificates.X509Chain,System.Net.Security.SslPolicyErrors,System.Boolean]' -as [type]
		if ($null -eq $callbackType)
		{throw 'the certificate callback type is not available on this platform'}
		# Bound by MethodInfo: the (type, target, method NAME) overload fails on both editions.
		$validateMethod = $check.GetType().GetMethod('ValidateHttp')
		$HttpHandler.ServerCertificateCustomValidationCallback = [System.Delegate]::CreateDelegate($callbackType, $check, $validateMethod)
	}

	return $check
}
