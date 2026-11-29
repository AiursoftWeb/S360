using System.ComponentModel.DataAnnotations;
using Aiursoft.UiStack.Layout;

namespace Aiursoft.S360.Models.ApiKeysViewModels;

public class EditViewModel : UiStackLayoutViewModel
{
    public EditViewModel()
    {
        PageTitle = "Edit API Key";
    }

    public Guid Id { get; set; }
    public string Prefix { get; set; } = string.Empty;
    public DateTime CreatedAt { get; set; }
    public DateTime? LastUsed { get; set; }
    public long TotalUses { get; set; }

    [Required(ErrorMessage = "The {0} is required.")]
    [StringLength(100, ErrorMessage = "The {0} must be at most {1} characters.")]
    [Display(Name = "Friendly Name")]
    public string Name { get; set; } = string.Empty;

    [Display(Name = "Enabled")]
    public bool IsEnabled { get; set; } = true;

    [Display(Name = "Allow production baseline reports")]
    public bool CanPublishBaselines { get; set; }

    public bool UserCanPublishBaselines { get; set; }

    [Required(ErrorMessage = "The {0} is required.")]
    [Display(Name = "Expiration Time")]
    public DateTime? ExpirationTime { get; set; }
}
