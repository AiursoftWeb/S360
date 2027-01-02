using System.Collections.Concurrent;
using System.Net;
using System.Text;
using System.Text.Json;
using System.Xml;
using System.Xml.Linq;
using Aiursoft.S360.Entities;
using Aiursoft.S360.SDK;

namespace Aiursoft.S360.Services.Licensing;

public sealed record FetchedPackageLicenseMetadata(
    string LicenseType,
    string? LicenseExpression,
    string? LicenseUrl);

public interface ILicenseMetadataFetcher
{
    Task<FetchedPackageLicenseMetadata?> FetchAsync(
        string ecosystem,
        string packageName,
        string version,
        string source,
        CancellationToken cancellationToken = default);
}

/// <summary>
/// Fetches NuGet .nuspec &lt;license&gt;/&lt;licenseUrl&gt; and npm package.json license metadata from
/// administrator-permitted internal/upstream HTTPS registries with strict SSRF, XXE, and size caps.
/// </summary>
public sealed class RegistryLicenseMetadataFetcher(
    IHttpClientFactory httpClientFactory,
    ILogger<RegistryLicenseMetadataFetcher> logger) : ILicenseMetadataFetcher
{
    public const string ClientName = "S360.LicenseMetadata";

    private const int MaxServiceIndexBytes = 256 * 1024;
    private const int MaxNuspecBytes = 1024 * 1024;
    private const int MaxNpmVersionJsonBytes = 2 * 1024 * 1024;
    private const int MaxNpmPackumentBytes = 8 * 1024 * 1024;

    private readonly ConcurrentDictionary<string, string> _nugetPackageBaseCache = new(StringComparer.OrdinalIgnoreCase);

    public async Task<FetchedPackageLicenseMetadata?> FetchAsync(
        string ecosystem,
        string packageName,
        string version,
        string source,
        CancellationToken cancellationToken = default)
    {
        if (ecosystem is not ("nuget" or "npm") ||
            !TrustPattern.IsValidConcretePackage(ecosystem, packageName, version))
        {
            return null;
        }

        string normalizedSource;
        try
        {
            normalizedSource = TrustPattern.NormalizeSource(source);
        }
        catch (ArgumentException)
        {
            return null;
        }

        if (!Uri.TryCreate(normalizedSource, UriKind.Absolute, out var sourceUri) ||
            !string.Equals(sourceUri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        return ecosystem switch
        {
            "nuget" => await FetchNuGetNuspecAsync(packageName, version, sourceUri, cancellationToken),
            "npm" => await FetchNpmMetadataAsync(packageName, version, sourceUri, cancellationToken),
            _ => null
        };
    }

    private async Task<FetchedPackageLicenseMetadata?> FetchNuGetNuspecAsync(
        string packageName,
        string version,
        Uri sourceUri,
        CancellationToken cancellationToken)
    {
        var packageBase = await ResolveNuGetPackageBaseAddressAsync(sourceUri, cancellationToken);
        if (packageBase == null)
            return null;

        var idLower = packageName.ToLowerInvariant();
        var candidates = BuildNuGetVersionCandidates(version);
        var client = httpClientFactory.CreateClient(ClientName);

        foreach (var verLower in candidates)
        {
            var nuspecUrl = $"{packageBase.TrimEnd('/')}/{Uri.EscapeDataString(idLower)}/{Uri.EscapeDataString(verLower)}/{Uri.EscapeDataString(idLower)}.nuspec";
            if (!IsSameOriginHttps(sourceUri, nuspecUrl))
                return null;

            var body = await ReadBoundedStringAsync(client, nuspecUrl, MaxNuspecBytes, cancellationToken);
            if (body != null)
            {
                var parsed = ParseNuspec(body);
                if (parsed == null)
                    logger.LogWarning("Failed to parse NuGet .nuspec XML license metadata from {Url}.", nuspecUrl);
                return parsed;
            }
        }

        return null;
    }

    private async Task<string?> ResolveNuGetPackageBaseAddressAsync(Uri sourceUri, CancellationToken cancellationToken)
    {
        var key = sourceUri.AbsoluteUri;
        if (_nugetPackageBaseCache.TryGetValue(key, out var cached))
            return cached;

        var client = httpClientFactory.CreateClient(ClientName);
        var json = await ReadBoundedStringAsync(client, key, MaxServiceIndexBytes, cancellationToken);
        if (string.IsNullOrWhiteSpace(json))
            return null;

        try
        {
            using var doc = JsonDocument.Parse(json);
            if (!doc.RootElement.TryGetProperty("resources", out var resources) ||
                resources.ValueKind != JsonValueKind.Array)
            {
                return null;
            }

            foreach (var item in resources.EnumerateArray())
            {
                if (!item.TryGetProperty("@type", out var typeProp) ||
                    !item.TryGetProperty("@id", out var idProp) ||
                    idProp.ValueKind != JsonValueKind.String)
                {
                    continue;
                }

                var matches = typeProp.ValueKind == JsonValueKind.String
                    ? typeProp.GetString()?.StartsWith("PackageBaseAddress", StringComparison.OrdinalIgnoreCase) == true
                    : typeProp.ValueKind == JsonValueKind.Array &&
                      typeProp.EnumerateArray().Any(e => e.ValueKind == JsonValueKind.String &&
                                                         e.GetString()?.StartsWith("PackageBaseAddress", StringComparison.OrdinalIgnoreCase) == true);

                if (!matches)
                    continue;

                var candidate = idProp.GetString()?.Trim();
                if (!string.IsNullOrWhiteSpace(candidate) && IsSameOriginHttps(sourceUri, candidate))
                {
                    _nugetPackageBaseCache[key] = candidate;
                    return candidate;
                }
            }
        }
        catch (JsonException ex)
        {
            logger.LogDebug(ex, "Invalid NuGet service index JSON from {Host}.", sourceUri.Host);
        }

        return null;
    }

    private async Task<FetchedPackageLicenseMetadata?> FetchNpmMetadataAsync(
        string packageName,
        string version,
        Uri sourceUri,
        CancellationToken cancellationToken)
    {
        var client = httpClientFactory.CreateClient(ClientName);
        var baseUrl = sourceUri.AbsoluteUri.TrimEnd('/');
        var escapedPath = EscapeNpmPackagePath(packageName);
        var singleVersionUrl = $"{baseUrl}/{escapedPath}/{Uri.EscapeDataString(version)}";

        if (IsSameOriginHttps(sourceUri, singleVersionUrl))
        {
            var versionJson = await ReadBoundedStringAsync(client, singleVersionUrl, MaxNpmVersionJsonBytes, cancellationToken);
            if (!string.IsNullOrWhiteSpace(versionJson))
            {
                var parsed = ParseNpmVersionMetadata(versionJson);
                if (parsed != null)
                    return parsed;
            }
        }

        // Fallback for registries that only serve full packuments for scoped packages
        var packumentUrl = $"{baseUrl}/{escapedPath}";
        if (!IsSameOriginHttps(sourceUri, packumentUrl))
            return null;

        var packumentJson = await ReadBoundedStringAsync(client, packumentUrl, MaxNpmPackumentBytes, cancellationToken);
        return string.IsNullOrWhiteSpace(packumentJson)
            ? null
            : ParseNpmVersionMetadata(packumentJson, version);
    }

    private async Task<string?> ReadBoundedStringAsync(
        HttpClient client,
        string url,
        int maxBytes,
        CancellationToken cancellationToken)
    {
        try
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, url);
            request.Headers.TryAddWithoutValidation("Accept", "application/json, application/xml, text/xml;q=0.9, */*;q=0.1");
            using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken);
            if (response.StatusCode != HttpStatusCode.OK)
                return null;

            if (response.Content.Headers.ContentLength is { } contentLength && contentLength > maxBytes)
            {
                logger.LogWarning("Skipped oversized license metadata response ({Bytes} bytes) from {Url}.", contentLength, url);
                return null;
            }

            await using var stream = await response.Content.ReadAsStreamAsync(cancellationToken);
            using var memory = new MemoryStream();
            var buffer = new byte[16 * 1024];
            var total = 0;
            while (true)
            {
                var read = await stream.ReadAsync(buffer, cancellationToken);
                if (read == 0) break;
                total += read;
                if (total > maxBytes)
                {
                    logger.LogWarning("Aborted license metadata response exceeding {MaxBytes} bytes from {Url}.", maxBytes, url);
                    return null;
                }
                memory.Write(buffer, 0, read);
            }

            memory.Position = 0;
            using var reader = new StreamReader(memory, Encoding.UTF8, detectEncodingFromByteOrderMarks: true);
            return (await reader.ReadToEndAsync(cancellationToken)).TrimStart('\uFEFF');
        }
        catch (Exception ex) when (ex is HttpRequestException || (ex is TaskCanceledException && !cancellationToken.IsCancellationRequested))
        {
            logger.LogDebug(ex, "License metadata fetch failed for {Url}.", url);
            return null;
        }
    }

    /// <summary>
    /// XXE-safe parser for NuGet .nuspec XML license metadata.
    /// Returns null on malformed/unparseable XML so callers never cache parse failures as "none".
    /// </summary>
    public static FetchedPackageLicenseMetadata? ParseNuspec(string nuspecXml)
    {
        if (string.IsNullOrWhiteSpace(nuspecXml))
            return null;

        var cleaned = nuspecXml.TrimStart('\uFEFF');
        if (string.IsNullOrWhiteSpace(cleaned))
            return null;

        try
        {
            var settings = new XmlReaderSettings
            {
                DtdProcessing = DtdProcessing.Prohibit,
                XmlResolver = null,
                MaxCharactersFromEntities = 0,
                MaxCharactersInDocument = 1_000_000
            };
            using var stringReader = new StringReader(cleaned);
            using var xmlReader = XmlReader.Create(stringReader, settings);
            var doc = XDocument.Load(xmlReader);
            var metadata = doc.Root?.Elements().FirstOrDefault(e => e.Name.LocalName.Equals("metadata", StringComparison.OrdinalIgnoreCase));
            if (metadata == null)
                return null;

            var licenseElement = metadata.Elements().FirstOrDefault(e => e.Name.LocalName.Equals("license", StringComparison.OrdinalIgnoreCase));
            var licenseUrlElement = metadata.Elements().FirstOrDefault(e => e.Name.LocalName.Equals("licenseUrl", StringComparison.OrdinalIgnoreCase));
            var normalizedUrl = NormalizeLicenseUrl(licenseUrlElement?.Value);

            if (licenseElement != null)
            {
                var rawType = licenseElement.Attribute("type")?.Value.Trim().ToLowerInvariant();
                var rawValue = Truncate(licenseElement.Value.Trim(), 500);
                if (rawType == PackageLicenseTypes.Expression && !string.IsNullOrWhiteSpace(rawValue))
                    return new FetchedPackageLicenseMetadata(PackageLicenseTypes.Expression, rawValue, normalizedUrl);
                if (rawType == PackageLicenseTypes.File)
                    return new FetchedPackageLicenseMetadata(PackageLicenseTypes.File, string.IsNullOrWhiteSpace(rawValue) ? null : rawValue, normalizedUrl);
                if (!string.IsNullOrWhiteSpace(rawValue))
                    return new FetchedPackageLicenseMetadata(PackageLicenseTypes.File, rawValue, normalizedUrl);
            }

            if (!string.IsNullOrWhiteSpace(normalizedUrl))
                return new FetchedPackageLicenseMetadata(PackageLicenseTypes.Url, null, normalizedUrl);

            return new FetchedPackageLicenseMetadata(PackageLicenseTypes.None, null, null);
        }
        catch (XmlException)
        {
            return null;
        }
    }

    /// <summary>
    /// Parses either a single-version npm registry JSON document or a full packument (when <paramref name="targetVersion"/> is provided).
    /// Supports standard string SPDX expressions, "SEE LICENSE IN *", URL strings, legacy object {type, url}, and legacy licenses arrays.
    /// </summary>
    public static FetchedPackageLicenseMetadata? ParseNpmVersionMetadata(string json, string? targetVersion = null)
    {
        if (string.IsNullOrWhiteSpace(json))
            return null;

        var cleaned = json.TrimStart('\uFEFF');
        if (string.IsNullOrWhiteSpace(cleaned))
            return null;

        try
        {
            using var doc = JsonDocument.Parse(cleaned);
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
                return null;

            JsonElement versionObj;
            if (!string.IsNullOrWhiteSpace(targetVersion))
            {
                if (!root.TryGetProperty("versions", out var versions) ||
                    versions.ValueKind != JsonValueKind.Object ||
                    !versions.TryGetProperty(targetVersion, out versionObj) ||
                    versionObj.ValueKind != JsonValueKind.Object)
                {
                    return null;
                }
            }
            else
            {
                if (root.TryGetProperty("versions", out _) && !root.TryGetProperty("version", out _))
                    return null;
                versionObj = root;
            }

            if (versionObj.TryGetProperty("license", out var licenseProp))
            {
                if (licenseProp.ValueKind == JsonValueKind.String)
                    return ClassifyNpmLicenseString(licenseProp.GetString(), null);

                if (licenseProp.ValueKind == JsonValueKind.Object)
                {
                    var typeText = licenseProp.TryGetProperty("type", out var t) && t.ValueKind == JsonValueKind.String
                        ? t.GetString()
                        : null;
                    var urlText = licenseProp.TryGetProperty("url", out var u) && u.ValueKind == JsonValueKind.String
                        ? NormalizeLicenseUrl(u.GetString())
                        : null;
                    return ClassifyNpmLicenseString(typeText, urlText);
                }
            }

            // Legacy npm package.json "licenses": [{ "type": "MIT", "url": "..." }]
            if (versionObj.TryGetProperty("licenses", out var licensesProp) &&
                licensesProp.ValueKind == JsonValueKind.Array)
            {
                var types = new List<string>();
                string? firstUrl = null;
                foreach (var item in licensesProp.EnumerateArray())
                {
                    if (item.ValueKind == JsonValueKind.String)
                    {
                        var text = item.GetString()?.Trim();
                        if (!string.IsNullOrWhiteSpace(text)) types.Add(text);
                    }
                    else if (item.ValueKind == JsonValueKind.Object)
                    {
                        if (item.TryGetProperty("type", out var t) && t.ValueKind == JsonValueKind.String)
                        {
                            var text = t.GetString()?.Trim();
                            if (!string.IsNullOrWhiteSpace(text)) types.Add(text);
                        }
                        if (firstUrl == null && item.TryGetProperty("url", out var u) && u.ValueKind == JsonValueKind.String)
                            firstUrl = NormalizeLicenseUrl(u.GetString());
                    }
                }

                if (types.Count > 0)
                {
                    var combined = types.Count == 1 ? types[0] : string.Join(" OR ", types);
                    return ClassifyNpmLicenseString(combined, firstUrl);
                }
                if (firstUrl != null)
                    return new FetchedPackageLicenseMetadata(PackageLicenseTypes.Url, null, firstUrl);
            }

            return new FetchedPackageLicenseMetadata(PackageLicenseTypes.None, null, null);
        }
        catch (JsonException)
        {
            return null;
        }
    }

    private static FetchedPackageLicenseMetadata ClassifyNpmLicenseString(string? raw, string? explicitUrl)
    {
        var trimmed = raw?.Trim();
        if (string.IsNullOrWhiteSpace(trimmed))
        {
            return !string.IsNullOrWhiteSpace(explicitUrl)
                ? new FetchedPackageLicenseMetadata(PackageLicenseTypes.Url, null, explicitUrl)
                : new FetchedPackageLicenseMetadata(PackageLicenseTypes.None, null, null);
        }

        if (trimmed.StartsWith("SEE LICENSE IN ", StringComparison.OrdinalIgnoreCase))
            return new FetchedPackageLicenseMetadata(PackageLicenseTypes.File, Truncate(trimmed, 500), explicitUrl);

        if (trimmed.StartsWith("http://", StringComparison.OrdinalIgnoreCase) ||
            trimmed.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
        {
            var url = NormalizeLicenseUrl(trimmed) ?? explicitUrl;
            return new FetchedPackageLicenseMetadata(PackageLicenseTypes.Url, null, url);
        }

        return new FetchedPackageLicenseMetadata(PackageLicenseTypes.Expression, Truncate(trimmed, 500), explicitUrl);
    }

    private static bool IsSameOriginHttps(Uri sourceUri, string candidateUrl) =>
        Uri.TryCreate(candidateUrl, UriKind.Absolute, out var candidateUri) &&
        string.Equals(candidateUri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase) &&
        string.IsNullOrEmpty(candidateUri.UserInfo) &&
        string.Equals(candidateUri.Host, sourceUri.Host, StringComparison.OrdinalIgnoreCase) &&
        candidateUri.Port == sourceUri.Port;

    private static string EscapeNpmPackagePath(string packageName)
    {
        if (packageName.StartsWith('@') && packageName.Contains('/'))
        {
            var slash = packageName.IndexOf('/');
            var scope = packageName[..slash];
            var pkg = packageName[(slash + 1)..];
            return $"{Uri.EscapeDataString(scope)}/{Uri.EscapeDataString(pkg)}";
        }
        return Uri.EscapeDataString(packageName);
    }

    private static List<string> BuildNuGetVersionCandidates(string version)
    {
        var lower = version.Trim().ToLowerInvariant();
        var list = new List<string> { lower };
        // NuGet flat-container strips SemVer build metadata (+...) and normalizes 4th zero revision (1.0.0.0 -> 1.0.0)
        var withoutBuild = lower.Split('+', 2)[0];
        var dashIdx = withoutBuild.IndexOf('-');
        var core = dashIdx >= 0 ? withoutBuild[..dashIdx] : withoutBuild;
        var suffix = dashIdx >= 0 ? withoutBuild[dashIdx..] : string.Empty;
        var parts = core.Split('.');
        if (parts.Length == 4 && parts[3] == "0")
            core = string.Join('.', parts[0], parts[1], parts[2]);
        var normalized = core + suffix;
        if (!string.Equals(normalized, lower, StringComparison.Ordinal))
            list.Add(normalized);
        return list;
    }

    private static string? NormalizeLicenseUrl(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
            return null;
        var trimmed = raw.Trim();
        if (Uri.TryCreate(trimmed, UriKind.Absolute, out var uri) &&
            string.IsNullOrEmpty(uri.UserInfo) &&
            (string.Equals(uri.Scheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase) ||
             string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase)))
        {
            return Truncate(uri.AbsoluteUri, 1000);
        }
        return null;
    }

    private static string? Truncate(string? value, int maxLength) =>
        value == null ? null : value.Length <= maxLength ? value : value[..maxLength];
}
