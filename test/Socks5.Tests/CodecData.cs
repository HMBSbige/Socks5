namespace Socks5.Tests;

// A message and its encoding.
public sealed record Sample(Codec Codec, object Message, string Hex)
{
	public byte[] Bytes => CodecData.H(Hex);

	public override string ToString()
	{
		return $"{Codec} {CodecData.Abbreviate(Hex)}";
	}
}

// An invalid encoding whose first ProvenAt bytes are the shortest prefix that proves it invalid.
public sealed record InvalidSample(Codec Codec, string Hex, int ProvenAt)
{
	public byte[] Bytes => CodecData.H(Hex);

	public override string ToString()
	{
		return $"{Codec} {Hex}";
	}
}

public static class CodecData
{
	private static readonly byte[] Ascending = [.. Enumerable.Range(0, byte.MaxValue).Select(i => (byte)i)];

	public static string MappedIPv4 { get; } = $"04{Repeat("00", 10)}FFFF010203040050";

	private static readonly (Socks5Address Address, string Hex)[] Addresses =
	[
		(default, "01000000000000"),
		(new Socks5Address("1.2.3.4", 80), "01010203040050"),
		(new Socks5Address("2001:db8::1", 443), $"0420010DB8{Repeat("00", 11)}0101BB"),
		(new Socks5Address("a", 0), "0301610000"),
		(new Socks5Address(new string('a', byte.MaxValue), ushort.MaxValue), $"03FF{Repeat("61", byte.MaxValue)}FFFF"),
	];

	private static readonly byte[] Commands = [0x00, 0x01, 0x02, 0x03, 0x7F];

	private static readonly byte[] Replies = [0x00, 0x01, 0x04, 0x7F, 0x08];

	private static readonly byte[] Fragments = [0x00, 0x00, 0x01, 0xFF, 0x80];

	private static readonly byte[] Interesting = [0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0xFF];

	// Canonical encodings: each message encodes to its bytes and decodes from them.
	public static Sample[] Samples { get; } =
	[
		.. Addresses.Select(a => new Sample(Codec.Address, a.Address, a.Hex)),
		new(Codec.Greeting, default(Socks5Greeting), "0500"),
		new(Codec.Greeting, new Socks5Greeting(H("00")), "050100"),
		new(Codec.Greeting, new Socks5Greeting(H("0002")), "05020002"),
		new(Codec.Greeting, new Socks5Greeting(H("80FE03")), "050380FE03"),
		new(Codec.Greeting, new Socks5Greeting(Ascending), $"05FF{Convert.ToHexString(Ascending)}"),
		new(Codec.MethodSelection, default(Socks5MethodSelection), "0500"),
		new(Codec.MethodSelection, new Socks5MethodSelection(Socks5Method.UsernamePassword), "0502"),
		new(Codec.MethodSelection, new Socks5MethodSelection(Socks5Method.NoAcceptableMethods), "05FF"),
		new(Codec.MethodSelection, new Socks5MethodSelection((Socks5Method)0x80), "0580"),
		new(Codec.Credential, default(Socks5Credential), "010000"),
		new(Codec.Credential, new Socks5Credential("user", "pass"), "0104757365720470617373"),
		new(Codec.Credential, new Socks5Credential("", "pass"), "01000470617373"),
		new(Codec.Credential, new Socks5Credential("user", ""), "01047573657200"),
		new(Codec.Credential, new Socks5Credential("ü", "€"), "0102C3BC03E282AC"),
		new(Codec.Credential, new Socks5Credential(new string('a', byte.MaxValue), new string('b', byte.MaxValue)), $"01FF{Repeat("61", byte.MaxValue)}FF{Repeat("62", byte.MaxValue)}"),
		new(Codec.PasswordResponse, default(Socks5PasswordResponse), "0100"),
		new(Codec.PasswordResponse, new Socks5PasswordResponse(1), "0101"),
		new(Codec.PasswordResponse, new Socks5PasswordResponse(0xFF), "01FF"),
		.. Addresses.Select((a, i) => new Sample(Codec.Request, new Socks5Request((Socks5Command)Commands[i], a.Address), $"05{Commands[i]:X2}00{a.Hex}")),
		.. Addresses.Select((a, i) => new Sample(Codec.Response, new Socks5Response((Socks5Reply)Replies[i], a.Address), $"05{Replies[i]:X2}00{a.Hex}")),
		.. Addresses.Select((a, i) => new Sample(Codec.UdpHeader, new Socks5UdpHeader(a.Address, Fragments[i]), $"0000{Fragments[i]:X2}{a.Hex}")),
	];

	// Valid encodings that a message does not encode to: an IPv4-mapped IPv6 address, RSV other than 0, VER 5 in a password response.
	public static Sample[] NonCanonical { get; } =
	[
		new(Codec.Address, new Socks5Address("1.2.3.4", 80), MappedIPv4),
		new(Codec.Request, new Socks5Request(Socks5Command.Connect, new Socks5Address("1.2.3.4", 80)), "0501FF01010203040050"),
		new(Codec.Request, new Socks5Request(Socks5Command.Connect, new Socks5Address("1.2.3.4", 80)), $"050100{MappedIPv4}"),
		new(Codec.Response, new Socks5Response(Socks5Reply.Succeeded, new Socks5Address("1.2.3.4", 80)), $"0500FF{MappedIPv4}"),
		new(Codec.UdpHeader, new Socks5UdpHeader(new Socks5Address("1.2.3.4", 80)), "FFFF0001010203040050"),
		new(Codec.UdpHeader, new Socks5UdpHeader(new Socks5Address("1.2.3.4", 80), 5), $"000005{MappedIPv4}"),
		new(Codec.PasswordResponse, new Socks5PasswordResponse(0), "0500"),
		new(Codec.PasswordResponse, new Socks5PasswordResponse(0xFF), "05FF"),
	];

	public static InvalidSample[] Invalid { get; } =
	[
		new(Codec.Address, "00010203040050", 1),
		new(Codec.Address, "02010203040050", 1),
		new(Codec.Address, "FF", 1),
		new(Codec.Address, "03000050", 2),
		new(Codec.Greeting, "040100", 1),
		new(Codec.Greeting, "00", 1),
		new(Codec.MethodSelection, "0400", 1),
		new(Codec.MethodSelection, "0100", 1),
		new(Codec.Credential, "0501610162", 1),
		new(Codec.Credential, "00", 1),
		new(Codec.PasswordResponse, "0000", 1),
		new(Codec.PasswordResponse, "0200", 1),
		new(Codec.PasswordResponse, "0400", 1),
		new(Codec.Request, "04010001010203040050", 1),
		new(Codec.Request, "05010002010203040050", 4),
		new(Codec.Request, "05010003000050", 5),
		new(Codec.Response, "05000006010203040050", 4),
		new(Codec.Response, "05000003000050", 5),
		new(Codec.UdpHeader, "00000000010203040050", 4),
		new(Codec.UdpHeader, "00000003000050", 5),
	];

	public static byte[] H(string hex)
	{
		return TestHex.Parse(hex);
	}

	public static string Repeat(string hex, int count)
	{
		return string.Concat(Enumerable.Repeat(hex, count));
	}

	public static string Abbreviate(string hex)
	{
		return hex.Length <= 48 ? hex : $"{hex.Substring(0, 48)}… ({hex.Length / 2} bytes)";
	}

	public static Sample[] ValidSamples(Codec codec)
	{
		return [.. Samples.Concat(NonCanonical).Where(s => s.Codec == codec)];
	}

	// Valid encodings (alone and followed by more bytes), invalid encodings, and seeded pseudo-random bytes,
	// half of them mutations of valid encodings so that they reach past the first byte.
	public static byte[][] Inputs(Codec codec)
	{
		byte[][] valid = [.. ValidSamples(codec).Select(s => s.Bytes)];
		Random random = new(1928 + Array.IndexOf(Codec.All, codec));
		List<byte[]> inputs = [.. valid, .. valid.Select(v => (byte[])[.. v, 0xAA, 0x55]), .. Invalid.Where(s => s.Codec == codec).Select(s => s.Bytes)];

		for (int i = 0; i < 200; i++)
		{
			byte[] input;

			if (i % 2 is 0)
			{
				input = new byte[random.Next(300)];

				for (int j = 0; j < input.Length; j++)
				{
					input[j] = NextByte(random);
				}
			}
			else
			{
				byte[] source = valid[random.Next(valid.Length)];
				input = new byte[random.Next(source.Length + 8)];
				random.NextBytes(input);
				source.AsSpan(0, Math.Min(source.Length, input.Length)).CopyTo(input);

				for (int j = random.Next(1, 4); j > 0 && input.Length > 0; j--)
				{
					input[random.Next(input.Length)] = NextByte(random);
				}
			}

			inputs.Add(input);
		}

		return [.. inputs];
	}

	private static byte NextByte(Random random)
	{
		return random.Next(2) is 0 ? Interesting[random.Next(Interesting.Length)] : (byte)random.Next(256);
	}
}
