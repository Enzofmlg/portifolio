# Livewire — File-upload extension validation bypass via crafted TemporaryUploadedFile name metadata (incomplete fix of CVE-2024-47823)

> Intended channel: **private GitHub Security Advisory** on `livewire/livewire`
> (GitHub is the CNA for Livewire). Not for VulDB.

## Summary
The fix for **CVE-2024-47823** (GHSA-f3cx-396f-7jqp, Livewire ≥ 3.5.2 / ≥ 2.12.7)
added server-side validation of the real file extension so that an upload validated
as an image could not also carry an executable `.php` extension. That validation can
be bypassed: Livewire's `TemporaryUploadedFile::getClientOriginalName()` **decodes**
the original name from a `-meta<base64>` segment embedded in the temporary file name,
and an attacker-supplied client filename may itself contain a `-meta<base64>` segment.
This makes the string that validation inspects (the raw temporary extension) differ
from the string returned by `getClientOriginalName()` (the decoded name applications
use for storage). An attacker can thus have an upload pass extension validation while
the decoded, stored name is an arbitrary byte sequence ending in `.php` — re-enabling
the exact Remote Code Execution scenario CVE-2024-47823 was meant to prevent.

## Affected
- **Confirmed:** `livewire/livewire` **v3.6.4**.
- **Likely:** all 3.x from the CVE-2024-47823 fix (3.5.2) up to 3.6.4, and the 2.x fix
  line (≥ 2.12.7), since the weakness is in the post-fix name-decoding path. 4.x not
  assessed.

## Root cause
`TemporaryUploadedFile::getClientOriginalName()` reconstructs the original name by
decoding a Base64 segment taken from the temporary path, roughly:
```php
return base64_decode(
    head(explode('-', last(explode('-meta', str($path)->replace('_', '/')))))
);
```
Because `explode('-meta', ...)` takes the **last** `-meta` occurrence and the
attacker controls the original `filename`, the attacker can embed a `-meta<base64>`
inside their own filename. Livewire wraps that filename into the temp name's meta
segment, but the decode then latches onto the attacker's **inner** `-meta`, decoding
a value the attacker fully controls — including control characters, invalid UTF-8,
and a trailing `.php`.

Meanwhile the post-CVE-2024-47823 validation (`shouldBlockPhpUpload()` /
`getClientOriginalExtension()`) inspects the **raw temporary** extension
(e.g. `php-metacG9j_woucGhw`), which is not in the PHP blocklist. So validation sees a
benign extension while storage (any app using `getClientOriginalName()`) receives a
different, dangerous name. The validated string and the stored string are decoupled.

## Proof of Concept
Upload one multipart file part with:
- `filename="a.php-metacG9j_woucGhw"`
- `Content-Type: image/png`
- body = a PNG/PHP polyglot (valid PNG header, PHP appended)

Observed:
- `POST /livewire/upload-file` → `200`, temp path
  `01Sal…-metaYS5waHAtbWV0YWNHOWpfd291Y0dodw==-.php-metacG9j_woucGhw`.
- `getClientOriginalName()` decodes `cG9j_woucGhw` → `cG9j/woucGhw` →
  bytes `70 6f 63 ff 0a 2e 70 68 70` = `poc\xff\n.php`.
- `getClientOriginalExtension()` of the temp file = `php-metacG9j_woucGhw` → **not**
  blocklisted → validation passes.

Filename-to-payload construction:
```
desired stored name:  b"poc\xff\n.php"
base64:               cG9j/woucGhw
"/" -> "_":           cG9j_woucGhw
sent filename:        a.php-meta + cG9j_woucGhw
```

## Impact
For any application that stores uploads using `getClientOriginalName()` on a
public/web-served disk — the scenario CVE-2024-47823's advisory explicitly describes
and that remains common — this bypass restores authenticated (or, depending on the
component, unauthenticated) **Remote Code Execution**, defeating the 3.5.2 fix.

The decoded name can contain arbitrary bytes. Combined with Flysystem
**CVE-2026-102601** (control-char normalizer bypassed by invalid UTF-8), a `\xff\n`
in the name is written to disk intact; the `\n` additionally evades the common nginx
`^/storage/.*\.php` deny rule. This was used to achieve RCE end-to-end against a
hardened deployment (reported at the application level for `andrewdwallo/erpsaas`).

## Suggested severity
High — a validation-bypass primitive (CWE-20 / CWE-434) that re-enables a previously
patched RCE pattern with low attacker requirements (control of a multipart filename).

## Remediation (Livewire)
- Validate the **same** string that applications receive from
  `getClientOriginalName()`, i.e. run the extension/`shouldBlockPhpUpload()` check on
  the decoded final name, not the raw temporary extension.
- Treat the decoded original name as untrusted: reject or sanitize control characters,
  invalid UTF-8, path separators, and nested `-meta` segments before it can influence
  a stored path or an extension decision.
- Consider not round-tripping the attacker-controlled original name through a
  decodable temp-name segment at all, or signing/escaping it so it cannot carry a
  second `-meta`.

## Related
- Incomplete fix of **CVE-2024-47823** (GHSA-f3cx-396f-7jqp).
- Interacts with Flysystem **CVE-2026-102601** (GHSA-cxf4-7mrp-vvpr).
- Distinct from **CVE-2025-54068** (hydration-based RCE) — that vector is not used here.

## Credits
Independent security research (responsible disclosure).
