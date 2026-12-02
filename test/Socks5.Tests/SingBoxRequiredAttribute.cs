namespace Socks5.Tests;

// Skips a test when sing-box is not on PATH.
internal sealed class SingBoxRequiredAttribute() : SkipAttribute("sing-box is not on PATH")
{
	public override async Task<bool> ShouldSkip(TestRegisteredContext context)
	{
		return !await SingBox.IsAvailableAsync();
	}
}
