using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Aiursoft.S360.Sqlite.Migrations
{
    /// <inheritdoc />
    public partial class AddLicenseRedlineGovernance : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<string>(
                name: "ManagedPolicyKey",
                table: "Rules",
                type: "TEXT",
                maxLength: 160,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "PolicyProfiles",
                table: "Rules",
                type: "TEXT",
                maxLength: 128,
                nullable: false,
                defaultValue: "all");

            migrationBuilder.AddColumn<int>(
                name: "RuleCategory",
                table: "Rules",
                type: "INTEGER",
                nullable: false,
                defaultValue: 0);

            migrationBuilder.CreateTable(
                name: "LicenseExemptions",
                columns: table => new
                {
                    Id = table.Column<int>(type: "INTEGER", nullable: false)
                        .Annotation("Sqlite:Autoincrement", true),
                    ExemptionCode = table.Column<string>(type: "TEXT", maxLength: 64, nullable: false),
                    Repository = table.Column<string>(type: "TEXT", maxLength: 240, nullable: false),
                    Ecosystem = table.Column<string>(type: "TEXT", maxLength: 10, nullable: false),
                    PackageName = table.Column<string>(type: "TEXT", maxLength: 214, nullable: false),
                    VersionRange = table.Column<string>(type: "TEXT", maxLength: 128, nullable: false),
                    ExemptionType = table.Column<int>(type: "INTEGER", nullable: false),
                    ElectedLicense = table.Column<string>(type: "TEXT", maxLength: 256, nullable: false),
                    Reason = table.Column<string>(type: "TEXT", maxLength: 2000, nullable: false),
                    EvidenceRef = table.Column<string>(type: "TEXT", maxLength: 500, nullable: false),
                    ApprovedBy = table.Column<string>(type: "TEXT", maxLength: 450, nullable: false),
                    ApprovedAtUtc = table.Column<DateTime>(type: "TEXT", nullable: false),
                    ExpiresAtUtc = table.Column<DateTime>(type: "TEXT", nullable: false),
                    Status = table.Column<int>(type: "INTEGER", nullable: false),
                    RevokedByUserId = table.Column<string>(type: "TEXT", maxLength: 450, nullable: true),
                    RevokedAtUtc = table.Column<DateTime>(type: "TEXT", nullable: true),
                    RevokeReason = table.Column<string>(type: "TEXT", maxLength: 2000, nullable: true),
                    ManagedPolicyKey = table.Column<string>(type: "TEXT", maxLength: 160, nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_LicenseExemptions", x => x.Id);
                });

            migrationBuilder.CreateTable(
                name: "RepositoryPolicyProfiles",
                columns: table => new
                {
                    Id = table.Column<int>(type: "INTEGER", nullable: false)
                        .Annotation("Sqlite:Autoincrement", true),
                    Repository = table.Column<string>(type: "TEXT", maxLength: 240, nullable: false),
                    Profile = table.Column<string>(type: "TEXT", maxLength: 32, nullable: false),
                    Reason = table.Column<string>(type: "TEXT", maxLength: 1000, nullable: false),
                    UpdatedByUserId = table.Column<string>(type: "TEXT", maxLength: 450, nullable: false),
                    UpdatedAtUtc = table.Column<DateTime>(type: "TEXT", nullable: false),
                    ManagedPolicyKey = table.Column<string>(type: "TEXT", maxLength: 160, nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_RepositoryPolicyProfiles", x => x.Id);
                });

            migrationBuilder.CreateIndex(
                name: "IX_Rules_ManagedPolicyKey",
                table: "Rules",
                column: "ManagedPolicyKey",
                unique: true);

            migrationBuilder.CreateIndex(
                name: "IX_LicenseExemptions_Ecosystem_PackageName_Status",
                table: "LicenseExemptions",
                columns: new[] { "Ecosystem", "PackageName", "Status" });

            migrationBuilder.CreateIndex(
                name: "IX_LicenseExemptions_ExemptionCode",
                table: "LicenseExemptions",
                column: "ExemptionCode",
                unique: true);

            migrationBuilder.CreateIndex(
                name: "IX_LicenseExemptions_ExpiresAtUtc",
                table: "LicenseExemptions",
                column: "ExpiresAtUtc");

            migrationBuilder.CreateIndex(
                name: "IX_LicenseExemptions_ManagedPolicyKey",
                table: "LicenseExemptions",
                column: "ManagedPolicyKey",
                unique: true);

            migrationBuilder.CreateIndex(
                name: "IX_RepositoryPolicyProfiles_ManagedPolicyKey",
                table: "RepositoryPolicyProfiles",
                column: "ManagedPolicyKey",
                unique: true);

            migrationBuilder.CreateIndex(
                name: "IX_RepositoryPolicyProfiles_Repository",
                table: "RepositoryPolicyProfiles",
                column: "Repository",
                unique: true);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "LicenseExemptions");

            migrationBuilder.DropTable(
                name: "RepositoryPolicyProfiles");

            migrationBuilder.DropIndex(
                name: "IX_Rules_ManagedPolicyKey",
                table: "Rules");

            migrationBuilder.DropColumn(
                name: "ManagedPolicyKey",
                table: "Rules");

            migrationBuilder.DropColumn(
                name: "PolicyProfiles",
                table: "Rules");

            migrationBuilder.DropColumn(
                name: "RuleCategory",
                table: "Rules");
        }
    }
}
