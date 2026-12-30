using OllamaManagementStudio.Shared;

namespace AgentService.Models
{
    public struct LLMModelInfo
    {
        [Flags]
        public enum Input
        {
            Text    = 0b0001,
            Image   = 0b0010,
            Audio   = 0b0100,
            Video   = 0b1000,
        }

        public required string Name { get; set; }

        public string? Description { get; set; }

        public required string LibraryURL { get; set; }

        public required string TargetTag { get; set; }

        public ulong MemoryUsage { get; set; }

        public uint ContextSize { get; set; }

        public Input InputTypes { get; set; }

        public ResultCode Validate()
        {
            if (string.IsNullOrWhiteSpace(Name))
                return ResultCode.VALIDATION_NAME_FAILED;
            else if (string.IsNullOrWhiteSpace(LibraryURL) || Uri.TryCreate(LibraryURL, UriKind.Absolute, out var url) == false || url.Host != "ollama.com")
                return ResultCode.VALIDATION_URL_FAILED;
            else if (string.IsNullOrWhiteSpace(TargetTag) || TryGetReference(out _) == false)
                return ResultCode.VALIDATION_TAG_FAILED;
            else if ((InputTypes & ~(Input.Text | Input.Image | Input.Audio | Input.Video)) != 0)
                return ResultCode.VALIDATION_INPUT_TYPES_FAILED;

            return ResultCode.VALIDATION_SUCCEEDED;
        }

        /// <summary>Describes a model that is only known by its canonical name.</summary>
        public static LLMModelInfo FromReference(string reference)
        {
            var colon = reference.LastIndexOf(':');
            var name = reference[..colon];
            var url = name.Split('/').Length switch
            {
                1 => $"https://ollama.com/library/{name}",
                2 => $"https://ollama.com/{name}",
                _ => $"https://{name}", // from another registry
            };
            return new LLMModelInfo { Name = name, LibraryURL = url, TargetTag = reference[(colon + 1)..] };
        }

        /// <summary>The name Ollama knows the model by. The tag may be given as "8b" or as "llama3:8b".</summary>
        public readonly bool TryGetReference(out string reference) =>
            ModelName.TryNormalize(TargetTag?.Contains(':') == true ? TargetTag : $"{Name}:{TargetTag}", out reference) && ModelName.IsCloud(reference) == false;
    }
}
