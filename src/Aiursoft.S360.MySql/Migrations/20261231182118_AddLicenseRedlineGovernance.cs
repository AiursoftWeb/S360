using System;
using Microsoft.EntityFrameworkCore.Metadata;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Aiursoft.S360.MySql.Migrations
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
                type: "varchar(160)",
                maxLength: 160,
                nullable: true)
                .Annotation("MySql:CharSet", "utf8mb4");

            migrationBuilder.AddColumn<string>(
                name: "PolicyProfiles",
                table: "Rules",
                type: "varchar(128)",
                maxLength: 128,
                nullable: false,
                defaultValue: "all")
                .Annotation("MySql:CharSet", "utf8mb4");

            migrationBuilder.AddColumn<int>(
                name: "RuleCategory",
                table: "Rules",
                type: "int",
                nullable: false,
                defaultValue: 0);

            migrationBuilder.CreateTable(
                name: "LicenseExemptions",
                columns: table => new
                {
                    Id = table.Column<int>(type: "int", nullable: false)
                        .Annotation("MySql:ValueGenerationStrategy", MySqlValueGenerationStrategy.IdentityColumn),
                    ExemptionCode = table.Column<string>(type: "varchar(64)", maxLength: 64, nullable: false)
                        .Annotation("MySql:CharSet", "utf8mb4"),
                    Repository = table.Column<string>(type: "varchar(240)", maxLength: 240, nullable: false)
                        .Annotation("MySql:CharSet", "utf8mb4"),
                    Ecosystem = table.Column<string>(type: "varchar(10)", maxLength: 10, nullable: false)
                        .Annotation("MySql:CharSet", "utf8mb4"),
                    PackageName = table.Column<string>(type: "varchar(214)", maxLength: 214, nullable: false)
                        .Annotation("MySql:CharSet", "utf8mb4"),
                    VersionRange = table.Column<string>(type: "varchar(128)", maxLength: 128, nullable: false)
                        .Annotation("MySql:CharSet", "utf8mb4"),
                    ExemptionType = table.Column<int>(type: "int", nullable: false),
                    ElectedLicense = table.Column<string>(type: "varchar(256)", maxLength: 256, nullable: false)
                        .Annotation("MySql:CharSet", "utf8mb4"),
                    Reason = table.Column<string>(type: "varchar(2000)", maxLength: 2000, nullable: false)
                        .Annotation("MySql:CharSet", "utf8mb4"),
                    EvidenceRef = table.Column<string>(type: "varchar(500)", maxLength: 500, nullable: false)
                        .Annotation("MySql:CharSet", "utf8mb4"),
                    ApprovedBy = table.Column<string>(type: "varchar(450)", maxLength: 450, nullable: false)
                        .Annotation("MySql:CharSet", "utf8mb4"),
                    ApprovedAtUtc = table.Column<DateTime>(type: "datetime(6)", nullable: false),
                    ExpiresAtUtc = table.Column<DateTime>(type: "datetime(6)", nullable: false),
                    Status = table.Column<int>(type: "int", nullable: false),
                    RevokedByUserId = table.Column<string>(type: "varchar(450)", maxLength: 450, nullable: true)
                        .Annotation("MySql:CharSet", "utf8mb4"),
                    RevokedAtUtc = table.Column<DateTime>(type: "datetime(6)", nullable: true),
                    RevokeReason = table.Column<string>(type: "varchar(2000)", maxLength: 2000, nullable: true)
                        .Annotation("MySql:CharSet", "utf8mb4"),
                    ManagedPolicyKey = table.Column<string>(type: "varchar(160)", maxLength: 160, nullable: true)
                        .Annotation("MySql:CharSet", "utf8mb4")
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_LicenseExemptions", x => x.Id);
                })
                .Annotation("MySql:CharSet", "utf8mb4");

            migrationBuilder.CreateTable(
                name: "RepositoryPolicyProfiles",
                columns: table => new
                {
                    Id = table.Column<int>(type: "int", nullable: false)
                        .Annotation("MySql:ValueGenerationStrategy", MySqlValueGenerationStrategy.IdentityColumn),
                    Repository = table.Column<string>(type: "varchar(240)", maxLength: 240, nullable: false)
                        .Annotation("MySql:CharSet", "utf8mb4"),
                    Profile = table.Column<string>(type: "varchar(32)", maxLength: 32, nullable: false)
                        .Annotation("MySql:CharSet", "utf8mb4"),
                    Reason = table.Column<string>(type: "varchar(1000)", maxLength: 1000, nullable: false)
                        .Annotation("MySql:CharSet", "utf8mb4"),
                    UpdatedByUserId = table.Column<string>(type: "varchar(450)", maxLength: 450, nullable: false)
                        .Annotation("MySql:CharSet", "utf8mb4"),
                    UpdatedAtUtc = table.Column<DateTime>(type: "datetime(6)", nullable: false),
                    ManagedPolicyKey = table.Column<string>(type: "varchar(160)", maxLength: 160, nullable: true)
                        .Annotation("MySql:CharSet", "utf8mb4")
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_RepositoryPolicyProfiles", x => x.Id);
                })
                .Annotation("MySql:CharSet", "utf8mb4");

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
