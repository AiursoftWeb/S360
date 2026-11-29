using System.ComponentModel.DataAnnotations;
using Aiursoft.UiStack.Layout;

namespace Aiursoft.S360.Models.ApiKeysViewModels;

public class CreateViewModel : UiStackLayoutViewModel
{
    public const int MaxExpirationDays = 36500;

    public CreateViewModel()
    {
        PageTitle = "Create API Key";
    }

    [Required(ErrorMessage = "The {0} is required.")]
    [StringLength(100, ErrorMessage = "The {0} must be at most {1} characters.")]
    [Display(Name = "Friendly Name")]
    public string Name { get; set; } = string.Empty;

    [Range(1, MaxExpirationDays, ErrorMessage = "Expiration must be between 1 day and 100 years.")]
    [Display(Name = "Expiration")]
    public int ExpirationDays { get; set; } = 365;

    [Display(Name = "Allow production baseline reports")]
    public bool CanPublishBaselines { get; set; }

    public bool UserCanPublishBaselines { get; set; }
}
