using System.IO.Pipelines;

namespace Socks5.Tests;

public sealed class HelperArgumentTests
{
	[Test]
	public async Task NullConnectionThrowsBeforeTheHandshake()
	{
		await Assert.That(() => { _ = Socks5Client.ConnectAsync((Stream)null!, default); }).ThrowsExactly<ArgumentNullException>().WithParameterName("stream");
		await Assert.That(() => { _ = Socks5Client.ConnectAsync((IDuplexPipe)null!, default); }).ThrowsExactly<ArgumentNullException>().WithParameterName("pipe");
		await Assert.That(() => { _ = Socks5Client.UdpAssociateAsync((Stream)null!); }).ThrowsExactly<ArgumentNullException>().WithParameterName("stream");
		await Assert.That(() => { _ = Socks5Client.UdpAssociateAsync((IDuplexPipe)null!); }).ThrowsExactly<ArgumentNullException>().WithParameterName("pipe");
		await Assert.That(() => { _ = Socks5Server.ReadRequestAsync((Stream)null!); }).ThrowsExactly<ArgumentNullException>().WithParameterName("stream");
		await Assert.That(() => { _ = Socks5Server.ReadRequestAsync((IDuplexPipe)null!); }).ThrowsExactly<ArgumentNullException>().WithParameterName("pipe");
	}
}
