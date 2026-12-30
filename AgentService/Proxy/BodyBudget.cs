namespace AgentService.Proxy;

/// <summary>
/// Limits how much request data the agent holds in memory, in total and per caller. Bodies stay in memory while Ollama
/// works on them, so without this a few keys could use up the machine's memory.
/// </summary>
public sealed class BodyBudget
{
    public const int MaxBody = 32 * 1024 * 1024; // enough for several images
    public const int PerCaller = 2 * MaxBody;
    public const int Total = 8 * MaxBody;

    private readonly Lock _lock = new();
    private readonly Dictionary<Guid, long> _callers = [];
    private long _total;

    public Reservation Reserve(Guid caller) => new(this, caller);

    public sealed class Reservation(BodyBudget budget, Guid caller) : IDisposable
    {
        private long _bytes;

        public void Add(int bytes)
        {
            lock (budget._lock)
            {
                var own = budget._callers.GetValueOrDefault(caller) + bytes;
                if (own > PerCaller || budget._total + bytes > Total)
                    throw new RequestRejectedException(StatusCodes.Status429TooManyRequests, "The agent is handling too much data right now. Try again when other requests have finished.");
                budget._callers[caller] = own;
                budget._total += bytes;
                _bytes += bytes;
            }
        }

        public void Dispose()
        {
            lock (budget._lock)
            {
                if (_bytes == 0) return;
                budget._total -= _bytes;
                if ((budget._callers[caller] -= _bytes) == 0) budget._callers.Remove(caller);
                _bytes = 0;
            }
        }
    }
}
