using Aiursoft.S360.Entities;
using Aiursoft.UiStack.Layout;

namespace Aiursoft.S360.Models.ApiKeysViewModels;

public class UsageViewModel : UiStackLayoutViewModel
{
    public UsageViewModel()
    {
        PageTitle = "API Key Usage";
    }

    public required ApiKey Key { get; set; }
    public string? RawKey { get; set; }
    public required string BaseUrl { get; set; }
}
