using System.Buffers;
using System.IO.Pipelines;

namespace Socks5.Tests;

// A Stream over one end of an in-memory connection that reads at most chunkLength bytes at a time. What it is asked to write reaches the other end
// only when it is flushed, then chunkLength bytes at a time.
internal sealed class TestStream(IDuplexPipe pipe, int chunkLength) : Stream
{
	private readonly ArrayBufferWriter<byte> _pending = new();

	// Sees each buffer that the stream is asked to write, as given.
	public Action<ReadOnlyMemory<byte>>? Writing { get; set; }

	public override bool CanRead => true;

	public override bool CanSeek => false;

	public override bool CanWrite => true;

	public override long Length => throw new NotSupportedException();

	public override long Position
	{
		get => throw new NotSupportedException();
		set => throw new NotSupportedException();
	}

	public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
	{
		ReadResult result = await pipe.Input.ReadAsync(cancellationToken);
		ReadOnlySequence<byte> chunk = result.Buffer.Slice(0, Math.Min(result.Buffer.Length, Math.Min(buffer.Length, chunkLength)));
		chunk.CopyTo(buffer.Span);
		pipe.Input.AdvanceTo(chunk.End);
		return (int)chunk.Length;
	}

	public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
	{
		Writing?.Invoke(buffer);

		if (cancellationToken.IsCancellationRequested)
		{
			return ValueTask.FromCanceled(cancellationToken);
		}

		_pending.Write(buffer.Span);
		return ValueTask.CompletedTask;
	}

	public override async Task FlushAsync(CancellationToken cancellationToken)
	{
		cancellationToken.ThrowIfCancellationRequested();
		ReadOnlyMemory<byte> pending = _pending.WrittenMemory;

		while (!pending.IsEmpty)
		{
			int length = Math.Min(pending.Length, chunkLength);
			await pipe.Output.WriteAsync(pending.Slice(0, length), cancellationToken);
			pending = pending.Slice(length);
		}

		_pending.ResetWrittenCount();
	}

	public override void Flush()
	{
		throw new NotSupportedException();
	}

	public override int Read(byte[] buffer, int offset, int count)
	{
		throw new NotSupportedException();
	}

	public override void Write(byte[] buffer, int offset, int count)
	{
		throw new NotSupportedException();
	}

	public override long Seek(long offset, SeekOrigin origin)
	{
		throw new NotSupportedException();
	}

	public override void SetLength(long value)
	{
		throw new NotSupportedException();
	}

	protected override void Dispose(bool disposing)
	{
		pipe.Input.Complete();
		pipe.Output.Complete();
		base.Dispose(disposing);
	}
}
