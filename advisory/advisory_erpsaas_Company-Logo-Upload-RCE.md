# ERPSaaS — Authenticated Remote Code Execution via Company Logo Upload (External Control of Stored File Name)

## Summary
ERPSaaS (`andrewdwallo/erpsaas`), a self-hosted Laravel + Filament accounting/ERP
platform, composes the storage name of the **company logo** upload directly from the
client-supplied original file name (`$file->getClientOriginalName()`), writing the
file onto a **public, web-served disk** (`->disk('public')`, `logos/company`). The
only server-side guard is a content MIME check (`mimetypes:image/png,image/jpeg`),
bypassable with a PNG/PHP polyglot. An authenticated user who can edit a company
profile can therefore write an attacker-named, attacker-controlled file into the
public storage directory and have it executed by the web server, yielding
**Remote Code Execution**. In a multi-tenant SaaS deployment this is a cross-tenant
compromise.

This exact dangerous pattern (storing with `getClientOriginalName()` on a public disk
behind a PHP-executing web server) is the one documented by Livewire advisory
**CVE-2024-47823**; ERPSaaS meets all of its stated preconditions. RCE was confirmed
dynamically in an isolated lab — including against a **hardened** web-server
configuration that denies PHP execution under `/storage` — by chaining the ERPSaaS
filename trust with a Livewire temp-file name-decoding weakness, Flysystem
**CVE-2026-102601**, and an nginx regex newline evasion (see **Validation**).

## Affected software
- **Product:** ERPSaaS (`andrewdwallo/erpsaas`)
- **Confirmed version:** v3.47.0 (latest release, 2026-03-05)
- **Vulnerable component:** `app/Filament/Company/Clusters/Settings/Pages/CompanyProfile.php` (company logo `FileUpload`)
- **Stack (lab):** Laravel 12.25.0, Filament 3.3.37, Livewire 3.6.4, PHP 8.3.38 (PHP-FPM), MySQL `utf8mb4`

## Classification
- **Primary type (CWE):** CWE-434 (Unrestricted Upload of File with Dangerous Type) and CWE-73 (External Control of File Name or Path)
- **Impact:** Authenticated Remote Code Execution (`www-data` context)
- **CVSS 3.1:** `AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H` = **8.8**
  (**9.9** with `S:C` for cross-tenant impact on a shared multi-tenant host)

## Root cause (ERPSaaS)
```php
// app/Filament/Company/Clusters/Settings/Pages/CompanyProfile.php
FileUpload::make('logo')
    ->visibility('public')
    ->disk('public')
    ->directory('logos/company')
    ->getUploadedFileNameForStorageUsing(
        static fn (TemporaryUploadedFile $file): string => (string) str($file->getClientOriginalName())
            ->prepend(Auth::user()->currentCompany->id . '_'),
    )
    ->acceptedFileTypes(['image/png', 'image/jpeg']),
```
1. **External control of the stored file name.** The storage name is `{company_id}_`
   + `$file->getClientOriginalName()`. Filament passes this straight to
   `storePubliclyAs()` with no `basename()`, no extension allow-listing, no control-
   character rejection. ERPSaaS overrides Filament's safe default (a random ULID plus
   a validated extension) with this unsafe callback.
2. **Public, web-served destination.** `->disk('public')` + `->visibility('public')`
   forces the file onto the `public` disk (→ `public/storage/logos/company/…`),
   served as static content.
3. **Guard is content-MIME only.** `acceptedFileTypes([...])` becomes a server-side
   `mimetypes:image/png,image/jpeg` rule (finfo content sniff). A PNG/PHP polyglot
   (leading `\x89PNG`, PHP appended) is reported as `image/png` and passes, while the
   stored name keeps a PHP extension.

## Attack paths
**(a) Baseline (deployments without storage hardening).** Upload a PNG/PHP polyglot
whose client filename ends in `.php`. It is stored as
`public/storage/logos/company/{id}_<name>.php`. On the standard Laravel web server
(nginx `location ~ \.php$` → PHP-FPM, or Apache + mod_php) requesting the file
executes the PHP. (This case matches CVE-2024-47823's described scenario.)

**(b) Confirmed in lab (against hardened web server).** When the web server adds the
widely-recommended rule denying PHP under `/storage`
(`location ~* ^/storage/.*\.php { deny all; }`, per Livewire GHSA-29cq-5w36-x7w3),
RCE is still achieved by chaining:
- a crafted client filename that abuses Livewire's `TemporaryUploadedFile` name
  encoding (a nested `-meta<base64>` segment) so that `getClientOriginalName()`
  decodes to arbitrary bytes `poc\xff\n.php`; ERPSaaS's only upload guard — the
  content MIME check — still passes the polyglot (Livewire itself applies no
  PHP/extension blocklist, so nothing there blocks the upload);
- the decoded stored name `poc\xff\n.php`, where the invalid UTF-8 byte `\xff` makes
  Flysystem's `WhitespacePathNormalizer` control-char check fail open
  (**CVE-2026-102601**), so the embedded `\n` is not rejected and the file is written;
- the `\n` in the stored name, which the nginx deny-regex `^/storage/.*\.php` cannot
  cross (`.` does not match LF), so the request falls through to `location ~ \.php$`
  and is executed by PHP-FPM.

The ERPSaaS-owned defect common to both paths is #1–#3 above: trusting the client
file name for a public-disk storage path. The remediation below closes both paths.

## Proof of Concept (benign)
Payload is a valid PNG with appended, non-destructive PHP (no shell/OS command):
```php
<?php echo "ERPSAAS_UPLOAD_POC::".(7*7)."::".php_uname("n"); ?>
```
Requesting the stored file returned the executed marker, proving code execution.

## Validation
- **Confirmed (dynamic, isolated loopback-only lab).** RCE reproduced on ERPSaaS
  v3.47.0 (stack above), against a hardened nginx that denies PHP under `/storage`.
  - Stored artifact: `storage/app/public/logos/company/1_poc\xff\n.php` (135 bytes),
    `sha256 08ab71df5b97be228553a5f55881e3b9649462bda9180c9e2ee252b5089a1869`,
    matching the payload.
  - `GET /storage/logos/company/1_poc%FF%0A.php` → `HTTP/1.1 200` +
    `ERPSAAS_UPLOAD_POC::49::<hostname>`.
  - Control: `GET /storage/logos/company/1_poc.php` → `403` (the hardening works for a
    plain `.php`; the chain is what defeats it).
  - The DB `UPDATE company_profiles.logo` fails (MySQL 1366, `0xFF` invalid in
    `utf8mb4`) and the save returns HTTP 500, but the file is written **before** the
    update, so execution is unaffected.
- **No application/server configuration was modified to obtain the result**; only the
  attacker-controlled payload, the intercepting proxy, and browser automation were used.

## Remediation (ERPSaaS)
- **Do not use the client file name for the storage path.** Remove the
  `getUploadedFileNameForStorageUsing(getClientOriginalName())` override; use a
  server-generated random name with an extension derived from the validated image
  type (e.g. `Str::ulid().'.png'`).
- Validate by decoding the image (`getimagesize` / re-encode), not by content MIME
  alone; reject control characters, invalid UTF-8, `..`, and path separators in names.
- Prefer a non-public disk served through a controller that sets a safe
  `Content-Type`/`Content-Disposition` instead of a directly web-served path.
- Deployment hardening: ensure no file under `public/storage` can reach the PHP
  interpreter (e.g. `location ^~ /storage/ { try_files $uri =404; }`).

## Related / novelty
- ERPSaaS: **0 GitHub Security Advisories**; the only NVD entry is **CVE-2026-135289**
  (a stored XSS) — a different class/component. This upload→RCE issue is not previously
  reported for ERPSaaS.
- The RCE pattern is the one documented by **CVE-2024-47823** (Livewire, fixed v3.5.2).
  ERPSaaS, running a patched Livewire, is still exploitable because the application
  opts into the unsafe `getClientOriginalName()` storage path; this advisory is the
  application-level instance.
- Livewire's `getClientOriginalName()` (v3.6.4) decodes an attacker-controlled
  `-meta<base64>` segment with no sanitization, so it can return arbitrary bytes
  (control characters, invalid UTF-8); this is what delivers `\xff\n` into the stored
  name. Livewire applies no PHP/extension blocklist by default (upload rules default
  to `required|file|max`), so nothing in Livewire blocks the upload; a plain
  `1_poc.php` is only stopped by the nginx `/storage` deny rule. This name-decoding
  behavior is at most a Livewire hardening item, not a separate vulnerability.
- Flysystem control-char normalizer bypass used in path (b) is the published
  **CVE-2026-102601**. The nginx newline/regex evasion is generic PCRE behavior.

## Credits

- **Researcher:** 11Lnz – Enzo Lenzi

