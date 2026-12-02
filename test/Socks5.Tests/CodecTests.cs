using System.Buffers;
using System.Net;
using System.Net.Sockets;
using static Socks5.Tests.CodecData;

namespace Socks5.Tests;

public sealed class CodecTests
{
	public static IEnumerable<Func<Codec>> Codecs()
	{
		return Codec.All.Select(c => new Func<Codec>(() => c));
	}

	public static IEnumerable<Func<Sample>> CanonicalSamples()
	{
		return Samples.Select(s => new Func<Sample>(() => s));
	}

	public static IEnumerable<Func<Sample>> DecodableSamples()
	{
		return Samples.Concat(NonCanonical).Select(s => new Func<Sample>(() => s));
	}

	public static IEnumerable<Func<InvalidSample>> InvalidSamples()
	{
		return Invalid.Select(s => new Func<InvalidSample>(() => s));
	}

	public static IEnumerable<Func<(Codec Codec, string Prefix, int Expected)>> RequiredLengths()
	{
		(Codec, string, int)[] cases =
		[
			(Codec.Address, "", 5),
			(Codec.Address, "01", 7),
			(Codec.Address, "04", 19),
			(Codec.Address, "03", 5),
			(Codec.Address, "0301", 5),
			(Codec.Address, "0303", 7),
			(Codec.Address, "03FF", 259),
			(Codec.Address, "01010203040050AA", 7),
			(Codec.Address, "00", 1),
			(Codec.Address, "0300", 2),
			(Codec.Greeting, "", 2),
			(Codec.Greeting, "05", 2),
			(Codec.Greeting, "0500AA", 2),
			(Codec.Greeting, "0503", 5),
			(Codec.Greeting, "05FF", 257),
			(Codec.Greeting, "04", 1),
			(Codec.MethodSelection, "", 2),
			(Codec.MethodSelection, "05", 2),
			(Codec.MethodSelection, "01", 1),
			(Codec.Credential, "", 3),
			(Codec.Credential, "01", 3),
			(Codec.Credential, "0100", 3),
			(Codec.Credential, "0104", 7),
			(Codec.Credential, "010461626364", 7),
			(Codec.Credential, "01046162636405", 12),
			(Codec.Credential, "01FF", 258),
			(Codec.Credential, $"01FF{Repeat("61", 255)}FF", 513),
			(Codec.Credential, "05", 1),
			(Codec.PasswordResponse, "", 2),
			(Codec.PasswordResponse, "01", 2),
			(Codec.PasswordResponse, "05", 2),
			(Codec.PasswordResponse, "02", 1),
			(Codec.Request, "", 8),
			(Codec.Request, "05", 8),
			(Codec.Request, "050100", 8),
			(Codec.Request, "05010001", 10),
			(Codec.Request, "05010004", 22),
			(Codec.Request, "05010003", 8),
			(Codec.Request, "0501000305", 12),
			(Codec.Request, "05010003FF", 262),
			(Codec.Request, "04", 1),
			(Codec.Request, "05010002", 4),
			(Codec.Response, "", 8),
			(Codec.Response, "05000004", 22),
			(Codec.UdpHeader, "", 8),
			(Codec.UdpHeader, "000000", 8),
			(Codec.UdpHeader, "FFFF0001", 10),
			(Codec.UdpHeader, "00000004", 22),
			(Codec.UdpHeader, "00000003FF", 262),
			(Codec.UdpHeader, "00000005", 4),
		];

		return cases.Select(c => new Func<(Codec, string, int)>(() => c));
	}

	[Test]
	[MethodDataSource(nameof(CanonicalSamples))]
	public async Task Encode_WritesExactlyTheEncoding(Sample sample)
	{
		MessageEncoder encoder = Codec.Encoder(sample.Message);
		int length = sample.Hex.Length / 2;
		byte[] buffer = new byte[length + 1];
		buffer.AsSpan().Fill(0xCC);

		bool shortEncoded = encoder.TryEncode(buffer.AsSpan(0, length - 1), out int shortWritten);
		bool untouched = buffer.All(b => b is 0xCC);
		bool encoded = encoder.TryEncode(buffer, out int bytesWritten);
		string hex = Convert.ToHexString(buffer);
		int written = encoder.Encode(buffer.AsSpan(0, length));

		await Assert.That(shortEncoded).IsFalse();
		await Assert.That(shortWritten).IsEqualTo(0);
		await Assert.That(untouched).IsTrue();
		await Assert.That(() => encoder.Encode(new byte[length - 1])).Throws<ArgumentException>().WithParameterName("destination");
		await Assert.That(encoded).IsTrue();
		await Assert.That(bytesWritten).IsEqualTo(length);
		await Assert.That(hex).IsEqualTo($"{sample.Hex}CC");
		await Assert.That(written).IsEqualTo(length);
		await Assert.That(encoder.EncodedLength).IsEqualTo(length);
	}

	[Test]
	[MethodDataSource(nameof(DecodableSamples))]
	public async Task Decode_ReadsTheMessageAndStopsAtItsEnd(Sample sample)
	{
		byte[] bytes = [.. sample.Bytes, 0xAA, 0x55];

		OperationStatus status = sample.Codec.Decode(bytes, out object value, out int bytesConsumed);

		await Assert.That(status).IsEqualTo(OperationStatus.Done);
		await Assert.That(bytesConsumed).IsEqualTo(bytes.Length - 2);
		await Assert.That(value).IsEqualTo(sample.Message);
		await Assert.That(sample.Codec.GetRequiredLength(bytes)).IsEqualTo(bytes.Length - 2);
	}

	[Test]
	[MethodDataSource(nameof(InvalidSamples))]
	public async Task Decode_ReportsInvalidDataAsSoonAsProven(InvalidSample sample)
	{
		byte[] bytes = sample.Bytes;

		OperationStatus unproven = sample.Codec.Decode(bytes.AsMemory(0, sample.ProvenAt - 1), out _, out _);
		OperationStatus proven = sample.Codec.Decode(bytes.AsMemory(0, sample.ProvenAt), out _, out _);
		OperationStatus status = sample.Codec.Decode(bytes, out object value, out int bytesConsumed);

		await Assert.That(unproven).IsNotEqualTo(OperationStatus.InvalidData);
		await Assert.That(proven).IsEqualTo(OperationStatus.InvalidData);
		await Assert.That(status).IsEqualTo(OperationStatus.InvalidData);
		await Assert.That(bytesConsumed).IsEqualTo(0);
		await Assert.That(value).IsEqualTo(sample.Codec.Default);
		await Assert.That(sample.Codec.GetRequiredLength(bytes)).IsEqualTo(bytes.Length);
	}

	[Test]
	[MethodDataSource(nameof(RequiredLengths))]
	public async Task GetRequiredLength_ReturnsTheShortestConsistentLength(Codec codec, string prefix, int expected)
	{
		await Assert.That(codec.GetRequiredLength(H(prefix))).IsEqualTo(expected);
	}

	[Test]
	[MethodDataSource(nameof(Codecs))]
	public async Task MaxEncodedLength_IsTheLongestEncoding(Codec codec)
	{
		await Assert.That(Samples.Where(s => s.Codec == codec).Max(s => s.Hex.Length / 2)).IsEqualTo(codec.MaxEncodedLength);
	}

	[Test]
	[MethodDataSource(nameof(Codecs))]
	public async Task GetRequiredLength_AgreesWithDecode_OnEveryPrefix(Codec codec)
	{
		string[] violations = [.. Inputs(codec).SelectMany(input => Violations(codec, input)).Take(10)];

		await Assert.That(violations).IsEmpty();
	}

	public static IEnumerable<Func<Workload>> CodecWorkloads()
	{
		yield return () => Exercise<Socks5Address>(Codec.Address, static (d, m) => { _ = m.Encode(d); _ = m.TryEncode(d, out _); }, static p => { _ = Socks5Address.GetRequiredLength(p.Span); _ = Socks5Address.Decode(p, out _, out _); });
		yield return () => Exercise<Socks5Greeting>(Codec.Greeting, static (d, m) => { _ = m.Encode(d); _ = m.TryEncode(d, out _); }, static p => { _ = Socks5Greeting.GetRequiredLength(p.Span); _ = Socks5Greeting.Decode(p, out _, out _); });
		yield return () => Exercise<Socks5MethodSelection>(Codec.MethodSelection, static (d, m) => { _ = m.Encode(d); _ = m.TryEncode(d, out _); }, static p => { _ = Socks5MethodSelection.GetRequiredLength(p.Span); _ = Socks5MethodSelection.Decode(p.Span, out _, out _); });
		yield return () => Exercise<Socks5Credential>(Codec.Credential, static (d, m) => { _ = m.Encode(d); _ = m.TryEncode(d, out _); }, static p => { _ = Socks5Credential.GetRequiredLength(p.Span); _ = Socks5Credential.Decode(p, out _, out _); });
		yield return () => Exercise<Socks5PasswordResponse>(Codec.PasswordResponse, static (d, m) => { _ = m.Encode(d); _ = m.TryEncode(d, out _); }, static p => { _ = Socks5PasswordResponse.GetRequiredLength(p.Span); _ = Socks5PasswordResponse.Decode(p.Span, out _, out _); });
		yield return () => Exercise<Socks5Request>(Codec.Request, static (d, m) => { _ = m.Encode(d); _ = m.TryEncode(d, out _); }, static p => { _ = Socks5Request.GetRequiredLength(p.Span); _ = Socks5Request.Decode(p, out _, out _); });
		yield return () => Exercise<Socks5Response>(Codec.Response, static (d, m) => { _ = m.Encode(d); _ = m.TryEncode(d, out _); }, static p => { _ = Socks5Response.GetRequiredLength(p.Span); _ = Socks5Response.Decode(p, out _, out _); });
		yield return () => Exercise<Socks5UdpHeader>(Codec.UdpHeader, static (d, m) => { _ = m.Encode(d); _ = m.TryEncode(d, out _); }, static p => { _ = Socks5UdpHeader.GetRequiredLength(p.Span); _ = Socks5UdpHeader.Decode(p, out _, out _); });
	}

	public static IEnumerable<Func<Workload>> SocketAddressWorkloads()
	{
		yield return () => Bridge("00000001010203040050", AddressFamily.InterNetwork);
		yield return () => Bridge("00000001010203040050", AddressFamily.InterNetworkV6);
		yield return () => Bridge($"0000000420010DB8{Repeat("00", 11)}0101BB", AddressFamily.InterNetworkV6);
		yield return () => Bridge($"000000{MappedIPv4}", AddressFamily.InterNetwork);
	}

	[Test]
	[MethodDataSource(nameof(CodecWorkloads))]
	[MethodDataSource(nameof(SocketAddressWorkloads))]
	public async Task Workload_DoesNotAllocate(Workload workload)
	{
		workload.Run();
		long before = GC.GetAllocatedBytesForCurrentThread();
		workload.Run();
		long allocated = GC.GetAllocatedBytesForCurrentThread() - before;

		await Assert.That(allocated).IsEqualTo(0);
	}

	// Checks the rules of GetRequiredLength and Decode over every prefix of input, including the read loop of a handshake.
	private static IEnumerable<string> Violations(Codec codec, byte[] input)
	{
		int[] required = new int[input.Length + 1];
		OperationStatus previous = OperationStatus.NeedMoreData;
		object? previousValue = null;
		int done = -1;

		for (int length = 0; length <= input.Length; length++)
		{
			ReadOnlyMemory<byte> prefix = input.AsMemory(0, length);
			required[length] = codec.GetRequiredLength(prefix.Span);
			OperationStatus status = codec.Decode(prefix, out object value, out int bytesConsumed);
			string at = $"{Convert.ToHexString(prefix.Span)}: {status}, required {required[length]}, consumed {bytesConsumed}";

			if (status is not (OperationStatus.Done or OperationStatus.NeedMoreData or OperationStatus.InvalidData))
			{
				yield return $"{at}: unexpected status";
			}

			bool decided = status is not OperationStatus.NeedMoreData;

			if (required[length] <= length != decided)
			{
				yield return $"{at}: GetRequiredLength disagrees with Decode";
			}

			if (status is not OperationStatus.Done && (bytesConsumed is not 0 || !value.Equals(codec.Default)))
			{
				yield return $"{at}: output not reset";
			}

			bool exact = status switch
			{
				OperationStatus.Done => required[length] == bytesConsumed,
				OperationStatus.InvalidData => required[length] == length,
				_ => required[length] <= codec.MaxEncodedLength
			};

			if (!exact)
			{
				yield return $"{at}: wrong required length";
			}

			bool stable = previous switch
			{
				OperationStatus.InvalidData => status is OperationStatus.InvalidData,
				OperationStatus.Done => status is OperationStatus.Done && bytesConsumed == done && value.Equals(previousValue),
				_ => true
			};

			if (!stable)
			{
				yield return $"{at}: more bytes changed the result {previous}";
			}

			if (status is OperationStatus.Done && done < 0)
			{
				done = bytesConsumed;
			}

			previous = status;
			previousValue = value;
		}

		if (done < 0)
		{
			yield break;
		}

		for (int length = 0; length < done; length++)
		{
			if (required[length] > done)
			{
				yield return $"{Convert.ToHexString(input.AsSpan(0, length))}: required {required[length]} exceeds the message length {done}";
			}
		}

		int have = 0;

		for (int need = required[0]; need > have && need <= input.Length; need = required[have])
		{
			have = need;
		}

		if (have != done)
		{
			yield return $"{Convert.ToHexString(input)}: the read loop ends at {have}, not at the message length {done}";
		}
	}

	private static Workload Exercise<T>(Codec codec, SpanAction<byte, T> encode, Action<ReadOnlyMemory<byte>> decode)
	{
		T[] messages = [.. Samples.Where(s => s.Codec == codec).Select(s => (T)s.Message)];
		byte[][] inputs = Inputs(codec);
		byte[] buffer = new byte[codec.MaxEncodedLength];

		return new Workload(codec.Name, () =>
		{
			foreach (T message in messages)
			{
				encode(buffer, message);
			}

			foreach (byte[] input in inputs)
			{
				for (int length = 0; length <= input.Length; length++)
				{
					decode(input.AsMemory(0, length));
				}
			}
		});
	}

	// A UDP relay's round trip: datagram → header → SocketAddress → header → datagram.
	private static Workload Bridge(string headerHex, AddressFamily family)
	{
		byte[] datagram = [.. H(headerHex), 0xAA, 0x55];
		SocketAddress socketAddress = new(family);
		byte[] buffer = new byte[Socks5UdpHeader.MaxEncodedLength];

		return new Workload($"{headerHex} via {family}", () =>
		{
			_ = Socks5UdpHeader.Decode(datagram, out Socks5UdpHeader header, out _);
			_ = header.Address.TryCopyTo(socketAddress);
			_ = new Socks5UdpHeader(new Socks5Address(socketAddress), header.Fragment).Encode(buffer);
		});
	}

	public sealed record Workload(string Name, Action Run)
	{
		public override string ToString()
		{
			return Name;
		}
	}
}
