using System.Text;
using System.Text.Json;
using AgentService.Security;
using Microsoft.Net.Http.Headers;
using OllamaManagementStudio.Shared;

namespace AgentService.Proxy;

/// <summary>The request is refused before it reaches Ollama.</summary>
public class RequestRejectedException(int statusCode, string message) : Exception(message)
{
    public int StatusCode { get; } = statusCode;
}

/// <summary>
/// Reads a JSON body, checks the models it names and writes it again. Ollama receives only what was checked,
/// so differences between its JSON parser and this one cannot be used to reach another model.
/// </summary>
public static class ModelRequest
{
    private static readonly JsonReaderOptions ReadOptions = new() { MaxDepth = 128 };
    private const int MaxProperties = 1000;

    // Properties that name a model in create and copy, besides model and name
    private static readonly string[] OtherModelProperties = ["from", "source", "destination"];
    // "insecure" makes Ollama use plain HTTP and follow redirects to any address
    private static readonly string[] RegistryOverrides = ["insecure", "username", "password"];
    // Changing one of these makes Ollama load the model again, and later requests do not change it back
    private static readonly string[] PlacementOptions = ["num_gpu", "main_gpu", "num_batch", "num_thread", "use_mmap", "use_mlock", "numa", "low_vram", "draft_num_predict"];

    /// <param name="RequireModel">False for copy, which has a source and a destination instead.</param>
    /// <param name="CreatesModels">Also checks the properties that name another model.</param>
    /// <param name="KeepsLoaded">Tells which models stay loaded whatever keep_alive the client sends.</param>
    public record Rules(bool RequireModel = true, bool CreatesModels = false, Func<string, bool>? KeepsLoaded = null);

    /// <returns>The new body, and the canonical name of the model it is about.</returns>
    public static async Task<(byte[] Body, string? Model)> ReadAsync(HttpRequest request, AccessGrant grant, Rules rules, BodyBudget.Reservation memory)
    {
        CheckHeaders(request);
        using var buffer = new MemoryStream();
        var chunk = new byte[64 * 1024];
        int read;
        while ((read = await request.Body.ReadAsync(chunk, request.HttpContext.RequestAborted)) > 0)
        {
            memory.Add(read);
            buffer.Write(chunk, 0, read);
        }
        try
        {
            ReadOnlySpan<byte> json = buffer.GetBuffer().AsSpan(0, (int)buffer.Length);
            if (json.StartsWith(Encoding.UTF8.Preamble)) json = json[Encoding.UTF8.Preamble.Length..];
            return Rewrite(json, grant, rules);
        }
        catch (Exception e) when (e is JsonException or InvalidOperationException) // the latter for invalid text inside strings
        {
            throw new RequestRejectedException(StatusCodes.Status400BadRequest, "The request body is not valid JSON.");
        }
    }

    public static void RejectCompression(HttpRequest request)
    {
        if (request.Headers.ContentEncoding.Count > 0 && request.Headers.ContentEncoding != "identity")
            throw new RequestRejectedException(StatusCodes.Status415UnsupportedMediaType, "Compressed request bodies are not supported.");
    }

    private static void CheckHeaders(HttpRequest request)
    {
        RejectCompression(request);
        if (string.IsNullOrEmpty(request.ContentType)) return;
        // Ollama ignores the type, and "curl -d" sends the form type, so many existing scripts do too
        if (!MediaTypeHeaderValue.TryParse(request.ContentType, out var type) ||
            !(type.MediaType.Equals("application/json", StringComparison.OrdinalIgnoreCase) ||
              type.MediaType.Equals("application/x-www-form-urlencoded", StringComparison.OrdinalIgnoreCase)))
            throw new RequestRejectedException(StatusCodes.Status415UnsupportedMediaType, "The request body must be application/json.");
    }

    /// <summary>One property of an object: its name, and where it is in the text. Text is set for string values.</summary>
    private readonly record struct Property(string Name, int Start, int ValueStart, int End, JsonTokenType Type, string? Text)
    {
        public bool Is(string name) => Name.Equals(name, StringComparison.OrdinalIgnoreCase);
        public bool IsOneOf(string[] names) => names.Contains(Name, StringComparer.OrdinalIgnoreCase);
    }

    /// <summary>Lists an object's properties without building a tree, which would need many times the memory of the text.</summary>
    /// <param name="textOf">Which string values are needed.</param>
    private static List<Property> ReadObject(ReadOnlySpan<byte> json, Func<string, bool> textOf)
    {
        var reader = new Utf8JsonReader(json, ReadOptions);
        reader.Read();
        if (reader.TokenType != JsonTokenType.StartObject)
            throw new RequestRejectedException(StatusCodes.Status400BadRequest, "The request body must be a JSON object.");
        var properties = new List<Property>();
        while (reader.Read() && reader.TokenType == JsonTokenType.PropertyName)
        {
            if (properties.Count == MaxProperties) throw new RequestRejectedException(StatusCodes.Status400BadRequest, "The request body has too many properties.");
            var (name, start) = (reader.GetString()!, (int)reader.TokenStartIndex);
            reader.Read();
            var (type, valueStart) = (reader.TokenType, (int)reader.TokenStartIndex);
            var text = type == JsonTokenType.String && textOf(name) ? reader.GetString() : null;
            reader.Skip();
            properties.Add(new Property(name, start, valueStart, (int)reader.BytesConsumed, type, text));
        }
        reader.Read(); // throws if anything follows the object
        return properties;
    }

    private static (byte[] Body, string? Model) Rewrite(ReadOnlySpan<byte> json, AccessGrant grant, Rules rules)
    {
        // Ollama matches property names without regard to case and keeps the last one
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var others = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        Property? modelProperty = null;
        var properties = ReadObject(json, name => name.Length <= 11 && (IsModel(name) || OtherModelProperties.Contains(name, StringComparer.OrdinalIgnoreCase)));
        foreach (var property in properties)
        {
            // Go also matches some other letters to ASCII ones, for example U+017F to "s"
            if (!Ascii.IsValid(property.Name))
                throw new RequestRejectedException(StatusCodes.Status400BadRequest, "Property names must be ASCII.");
            if (!seen.Add(property.Name))
                throw new RequestRejectedException(StatusCodes.Status400BadRequest, "The request body contains the same property twice.");
            if (IsModel(property.Name))
            {
                if (modelProperty is not null)
                    throw new RequestRejectedException(StatusCodes.Status400BadRequest, "Send either \"model\" or \"name\", not both.");
                modelProperty = property;
            }
            else if (rules.CreatesModels && property.Type != JsonTokenType.Null && property.IsOneOf(OtherModelProperties))
                others[property.Name] = Authorize(property.Text, grant);
            // Used by "create" for a model that runs on another machine
            else if (property.Is("remote_host")) throw CloudModel();
        }

        string? model = null;
        if (modelProperty is { } found) model = Authorize(found.Text, grant);
        else if (rules.RequireModel) throw new RequestRejectedException(StatusCodes.Status400BadRequest, "\"model\" is required.");

        var keepLoaded = model is not null && rules.KeepsLoaded?.Invoke(model) == true;
        var protectPlacement = keepLoaded && !grant.Scopes.Contains(Scopes.Control);
        using var output = new MemoryStream(json.Length + 256);
        output.WriteByte((byte)'{');
        foreach (var property in properties)
        {
            if (IsModel(property.Name)) WriteString(output, "model", model!);
            else if (others.TryGetValue(property.Name, out var other)) WriteString(output, property.Name, other);
            else if (property.IsOneOf(RegistryOverrides) || (keepLoaded && property.Is("keep_alive"))) continue;
            else if (protectPlacement && property.Is("options") && property.Type == JsonTokenType.StartObject)
            {
                Separate(output);
                output.Write("\"options\":{"u8);
                var options = json[property.ValueStart..property.End];
                foreach (var option in ReadObject(options, _ => false).Where(o => !o.IsOneOf(PlacementOptions)).ToArray()) WriteRaw(output, options[option.Start..option.End]);
                output.WriteByte((byte)'}');
            }
            else WriteRaw(output, json[property.Start..property.End]);
        }
        // Also when the client sent none, because Ollama would then apply its default of five minutes
        if (keepLoaded) WriteRaw(output, "\"keep_alive\":-1"u8);
        output.WriteByte((byte)'}');
        return (output.ToArray(), model);
    }

    private static void Separate(MemoryStream output)
    {
        if (output.GetBuffer()[output.Length - 1] != '{') output.WriteByte((byte)',');
    }

    private static void WriteRaw(MemoryStream output, ReadOnlySpan<byte> text)
    {
        Separate(output);
        output.Write(text);
    }

    private static void WriteString(MemoryStream output, string name, string value) =>
        WriteRaw(output, Encoding.UTF8.GetBytes($"{JsonSerializer.Serialize(name)}:{JsonSerializer.Serialize(value)}"));

    private static bool IsModel(string name) => name.Equals("model", StringComparison.OrdinalIgnoreCase) || name.Equals("name", StringComparison.OrdinalIgnoreCase);

    /// <summary>Returns the canonical name if the caller may use the model.</summary>
    public static string Authorize(string? name, AccessGrant grant)
    {
        if (!ModelName.TryNormalize(name, out var model))
            throw new RequestRejectedException(StatusCodes.Status400BadRequest, "The model name is not valid.");
        if (ModelName.IsCloud(model)) throw CloudModel();
        if (!ModelName.IsAllowed(model, grant.Models))
            throw new RequestRejectedException(StatusCodes.Status403Forbidden, $"You do not have access to the model {model}.");
        return model;
    }

    private static RequestRejectedException CloudModel() =>
        new(StatusCodes.Status403Forbidden, "Models that run outside this machine are not available here.");
}
