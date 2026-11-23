# C# / .NET Secure Coding Module (ASP.NET Core)

- **ID:** `lang-csharp-secure-coding`
- **Scope:** Language module `csharp` — installed when `*.csproj`, `*.sln` or `*.cs` files are detected.
- Cross-reference: `law-01` … `law-07`.

---

## 1. Law → .NET map

| Law | Use | Never |
| :--- | :--- | :--- |
| 1 Directories | `UseStaticFiles()` only for `wwwroot`; do **not** call `UseDirectoryBrowser()` | `UseDirectoryBrowser` in production |
| 2 Uploads | Validate magic bytes of `IFormFile`, `Path.GetRandomFileName()`/`Guid` names, `RequestSizeLimit` | `file.FileName` as path, trusting `ContentType` |
| 3 SQL | EF Core LINQ, `FromSqlInterpolated`, Dapper parameters (`new { id }`) | `FromSqlRaw($"...{x}")`, string concatenation |
| 4 AuthZ | `[Authorize(Policy="...")]` + resource-based `IAuthorizationService`, ownership in the query | `[AllowAnonymous]` shortcuts |
| 5 XSS/CSP | Razor auto-encoding, CSP middleware/header | `Html.Raw(userInput)` |
| 6 Secrets | User Secrets (dev), environment variables / Key Vault (prod) | Secrets in `appsettings.json` committed to Git |
| 7 CSRF/Brute force | `[AutoValidateAntiforgeryToken]`, Identity lockout, `SameSite=Strict` cookies | `BinaryFormatter`, `Process.Start(cmd)` with shell |

## 2. Program.cs baseline

```csharp
builder.Services.AddControllersWithViews(o => o.Filters.Add(new AutoValidateAntiforgeryTokenAttribute()));
builder.Services.Configure<IdentityOptions>(o => {
    o.Lockout.MaxFailedAccessAttempts = 5;
    o.Lockout.DefaultLockoutTimeSpan = TimeSpan.FromMinutes(15);
    o.Password.RequiredLength = 12;
});
builder.Services.ConfigureApplicationCookie(o => {
    o.Cookie.HttpOnly = true;
    o.Cookie.SecurePolicy = CookieSecurePolicy.Always;
    o.Cookie.SameSite = SameSiteMode.Strict;
});
app.UseHsts();
app.UseHttpsRedirection();
app.Use(async (ctx, next) => {
    ctx.Response.Headers["X-Content-Type-Options"] = "nosniff";
    ctx.Response.Headers["X-Frame-Options"] = "DENY";
    ctx.Response.Headers["Content-Security-Policy"] = "default-src 'self'; frame-ancestors 'none'";
    await next();
});
```

## 3. Dangerous constructs

```text
BinaryFormatter / SoapFormatter / NetDataContractSerializer / LosFormatter     (removed/unsafe: use System.Text.Json)
Process.Start("cmd", "/c " + x)     -> ProcessStartInfo with ArgumentList and UseShellExecute=false
Path.Combine(root, userInput)       -> Path.GetFullPath then StartsWith(root + Path.DirectorySeparatorChar)
XmlDocument without XmlResolver = null  /  DtdProcessing.Parse
```

## 4. Supply chain

```sh
dotnet list package --vulnerable --include-transitive
dotnet restore --locked-mode        # with <RestorePackagesWithLockFile>true</RestorePackagesWithLockFile>
```
- Commit `packages.lock.json`; use Central Package Management; restrict NuGet sources via `nuget.config` + package source mapping.

## Verification checklist
- [ ] `dotnet list package --vulnerable` clean
- [ ] `npx ai-security-guidance audit` shows no CRITICAL/HIGH
- [ ] No `BinaryFormatter`, `Html.Raw` or `FromSqlRaw` with interpolation on untrusted data
