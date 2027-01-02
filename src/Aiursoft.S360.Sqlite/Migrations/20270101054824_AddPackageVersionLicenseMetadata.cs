using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Aiursoft.S360.Sqlite.Migrations
{
    /// <inheritdoc />
    public partial class AddPackageVersionLicenseMetadata : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<DateTime>(
                name: "LicenseCheckedAtUtc",
                table: "PackageVersions",
                type: "TEXT",
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "LicenseExpression",
                table: "PackageVersions",
                type: "TEXT",
                maxLength: 500,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "LicenseType",
                table: "PackageVersions",
                type: "TEXT",
                maxLength: 32,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "LicenseUrl",
                table: "PackageVersions",
                type: "TEXT",
                maxLength: 1000,
                nullable: true);

            migrationBuilder.CreateIndex(
                name: "IX_PackageVersions_LicenseCheckedAtUtc",
                table: "PackageVersions",
                column: "LicenseCheckedAtUtc");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropIndex(
                name: "IX_PackageVersions_LicenseCheckedAtUtc",
                table: "PackageVersions");

            migrationBuilder.DropColumn(
                name: "LicenseCheckedAtUtc",
                table: "PackageVersions");

            migrationBuilder.DropColumn(
                name: "LicenseExpression",
                table: "PackageVersions");

            migrationBuilder.DropColumn(
                name: "LicenseType",
                table: "PackageVersions");

            migrationBuilder.DropColumn(
                name: "LicenseUrl",
                table: "PackageVersions");
        }
    }
}
