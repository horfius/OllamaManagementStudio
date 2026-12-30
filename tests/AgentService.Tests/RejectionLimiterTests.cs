using System.Net;
using AgentService.Security;

namespace AgentService.Tests;

public class RejectionLimiterTests
{
    [Fact]
    public void Counts_an_ipv6_network_as_one_client()
    {
        var limiter = new RejectionLimiter();
        for (var i = 0; i < RejectionLimiter.PerMinute; i++) Assert.True(limiter.TryReserve(IPAddress.Parse($"2001:db8::{i + 1}"), out _));
        Assert.False(limiter.TryReserve(IPAddress.Parse("2001:db8::ffff"), out _));
        Assert.True(limiter.TryReserve(IPAddress.Parse("2001:db8:0:1::1"), out _));
    }

    [Fact]
    public void Released_attempts_do_not_count()
    {
        var limiter = new RejectionLimiter();
        for (var i = 0; i < 3 * RejectionLimiter.PerMinute; i++)
        {
            Assert.True(limiter.TryReserve(IPAddress.Loopback, out var window));
            limiter.Release(window);
        }
    }
}
