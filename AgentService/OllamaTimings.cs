namespace AgentService;

/// <summary>How the agent paces itself around Ollama. Fixed in production, shortened by tests.</summary>
public record OllamaTimings
{
    public TimeSpan ProbeInterval { get; init; } = TimeSpan.FromSeconds(10);
    public TimeSpan ProbeTimeout { get; init; } = TimeSpan.FromSeconds(5);
    /// <summary>One failed probe is confirmed after this pause before Ollama counts as down.</summary>
    public TimeSpan ConfirmDelay { get; init; } = TimeSpan.FromSeconds(2);
    /// <summary>How long a started Ollama may take to answer.</summary>
    public TimeSpan StartTimeout { get; init; } = TimeSpan.FromSeconds(60);
    /// <summary>An Ollama that ran this long gets an immediate restart again.</summary>
    public TimeSpan HealthyAfter { get; init; } = TimeSpan.FromSeconds(60);
    /// <summary>The agent restarts its own Ollama after this long without an answer. Longer than any busy spell.</summary>
    public TimeSpan HungAfter { get; init; } = TimeSpan.FromMinutes(5);
    public TimeSpan FirstPause { get; init; } = TimeSpan.FromSeconds(10);
    public TimeSpan LongestPause { get; init; } = TimeSpan.FromMinutes(5);
    public TimeSpan ModelCheckInterval { get; init; } = TimeSpan.FromSeconds(10);
    public TimeSpan UnloadTimeout { get; init; } = TimeSpan.FromSeconds(30);

    /// <summary>The pause after a number of failures in a row.</summary>
    public TimeSpan PauseAfter(int failures) =>
        TimeSpan.FromSeconds(Math.Min(LongestPause.TotalSeconds, FirstPause.TotalSeconds * Math.Pow(2, Math.Clamp(failures - 1, 0, 20))));
}
