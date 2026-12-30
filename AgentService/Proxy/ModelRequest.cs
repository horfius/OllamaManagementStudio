using System.Text;
using System.Text.Encodings.Web;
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
    private static readonly JsonDocumentOptions ReadOptions = new() { MaxDepth = 128 };
    private static readonly JsonWriterOptions WriteOptions = new() { Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping, MaxDepth = 128 };

    // Properties that name a model in create and copy, besides model and name
    private static readonly string[] OtherModelProperties = ["from", "source", "destination"];

    /// <param name="requireModel">False for copy, which has a source and a destination instead.</param>
    /// <param name="createsModels">Also checks the properties that name another model.</param>
    /// <param name="keepsLoaded">Tells which models stay loaded whatever keep_alive the client sends.</param>
    /// <returns>The new body, and the canonical name of the model it is about.</returns>
    public static async Task<(byte[] Body, string? Model)> ReadAsync(
        HttpRequest request, AccessGrant grant, bool requireModel, bool createsModels, Func<string, bool>? keepsLoaded = null)
    {
        CheckHeaders(request);
        try
        {
            using var document = await JsonDocument.ParseAsync(request.Body, ReadOptions, request.HttpContext.RequestAborted);
            return Rewrite(document.RootElement, grant, requireModel, createsModels, keepsLoaded);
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

    private static (byte[] Body, string? Model) Rewrite(JsonElement body, AccessGrant grant, bool requireModel, bool createsModels, Func<string, bool>? keepsLoaded)
    {
        if (body.ValueKind != JsonValueKind.Object)
            throw new RequestRejectedException(StatusCodes.Status400BadRequest, "The request body must be a JSON object.");

        // Ollama matches property names without regard to case and keeps the last one
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var others = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        JsonProperty? modelProperty = null;
        foreach (var property in body.EnumerateObject())
        {
            // Go also matches some other letters to ASCII ones, for example U+017F to "s"
            if (!Ascii.IsValid(property.Name))
                throw new RequestRejectedException(StatusCodes.Status400BadRequest, "Property names must be ASCII.");
            if (!seen.Add(property.Name))
                throw new RequestRejectedException(StatusCodes.Status400BadRequest, "The request body contains the same property twice.");
            if (IsModel(property))
            {
                if (modelProperty is not null)
                    throw new RequestRejectedException(StatusCodes.Status400BadRequest, "Send either \"model\" or \"name\", not both.");
                modelProperty = property;
            }
            else if (createsModels && property.Value.ValueKind != JsonValueKind.Null && OtherModelProperties.Contains(property.Name, StringComparer.OrdinalIgnoreCase))
                others[property.Name] = Authorize(property.Value.ValueKind == JsonValueKind.String ? property.Value.GetString() : null, grant);
            // Used by "create" for a model that runs on another machine
            else if (property.Name.Equals("remote_host", StringComparison.OrdinalIgnoreCase)) throw CloudModel();
        }

        string? model = null;
        if (modelProperty is { } found)
            model = Authorize(found.Value.ValueKind == JsonValueKind.String ? found.Value.GetString() : null, grant);
        else if (requireModel)
            throw new RequestRejectedException(StatusCodes.Status400BadRequest, "\"model\" is required.");

        var keepLoaded = model is not null && keepsLoaded?.Invoke(model) == true;
        using var output = new MemoryStream();
        using (var writer = new Utf8JsonWriter(output, WriteOptions))
        {
            writer.WriteStartObject();
            foreach (var property in body.EnumerateObject())
            {
                if (IsModel(property)) writer.WriteString("model", model);
                else if (others.TryGetValue(property.Name, out var other)) writer.WriteString(property.Name, other);
                else if (!keepLoaded || !property.Name.Equals("keep_alive", StringComparison.OrdinalIgnoreCase)) property.WriteTo(writer);
            }
            // Also when the client sent none, because Ollama would then apply its default of five minutes
            if (keepLoaded) writer.WriteNumber("keep_alive", -1);
            writer.WriteEndObject();
        }
        return (output.ToArray(), model);
    }

    private static bool IsModel(JsonProperty property) =>
        property.Name.Equals("model", StringComparison.OrdinalIgnoreCase) || property.Name.Equals("name", StringComparison.OrdinalIgnoreCase);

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
