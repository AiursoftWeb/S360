using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Aiursoft.S360.MySql.Migrations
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
                type: "datetime(6)",
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "LicenseExpression",
                table: "PackageVersions",
                type: "varchar(500)",
                maxLength: 500,
                nullable: true)
                .Annotation("MySql:CharSet", "utf8mb4");

            migrationBuilder.AddColumn<string>(
                name: "LicenseType",
                table: "PackageVersions",
                type: "varchar(32)",
                maxLength: 32,
                nullable: true)
                .Annotation("MySql:CharSet", "utf8mb4");

            migrationBuilder.AddColumn<string>(
                name: "LicenseUrl",
                table: "PackageVersions",
                type: "varchar(1000)",
                maxLength: 1000,
                nullable: true)
                .Annotation("MySql:CharSet", "utf8mb4");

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
