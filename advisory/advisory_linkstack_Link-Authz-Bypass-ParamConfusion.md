# LinkStack ≤ 4.8.8 — Authorization Bypass (IDOR) on Link Operations via Route-vs-Input Parameter Confusion

## Summary

LinkStack is a self-hosted link-in-bio platform (a Linktree alternative, Laravel-based). Its per-link management endpoints (edit, delete, reorder, edit CSS/icon, clear icon) are protected against cross-user access by a dedicated middleware, `App\Http\Middleware\LinkId`, aliased `link-id`, which verifies that the link identified by the **route** parameter `{id}` belongs to the authenticated user and otherwise returns HTTP 403.

The controllers behind those routes, however, do not act on the route parameter the middleware validated. They read the link id from **`$request->id`**, which in Laravel resolves from the **request input bag (query string / POST body)** first and only falls back to the route parameter when the input key is absent. Because the authorization layer and the business-logic layer read the link id from two different sources, an attacker can satisfy the middleware with a link they own (in the URL path) while supplying a **victim's** link id as an `id` query/body parameter that the controller actually operates on.

The result is a full authorization bypass: any authenticated user can **edit, repoint, delete, reorder, and restyle the links of any other user** on the instance.

- **Vendor/Product:** LinkStackOrg / LinkStack
- **Affected version (verified):** 4.8.8 (latest release, tag `v4.8.8`). **Dynamically confirmed** in an isolated lab instance of the official `linkstackorg/linkstack:v4.8.8` image (see "Validation").
- **Vulnerability class:** CWE-639 (Authorization Bypass Through User-Controlled Key) / CWE-863 (Incorrect Authorization), via request parameter-source confusion (akin to CWE-235 / HTTP Parameter Pollution).
- **Privilege required:** Any authenticated user (self-service registration is enabled by the installer's default, so the practical barrier is an account anyone can create).
- **Impact:** Integrity and availability of every other user's links (e.g. silently repointing a victim's button to a phishing/malware URL; deleting a victim's links). Target link ids need not be guessed — they are emitted in clear in the victim's public page HTML (the `id` attribute of each `<a>` button), so any visitor can harvest them.

## CVSS

**CVSS 3.1: 7.1 (High)** — `AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:L`

`I:H` reflects arbitrary modification of any user's link destinations (stored, and served to that user's page visitors — e.g. repointing to a phishing site); `A:L` reflects deletion of individual links/icons. `PR:L` reflects the need for any authenticated account.

## Root cause

### The authorization middleware validates the route parameter

`app/Http/Middleware/LinkId.php` (LinkStack 4.8.8):

```php
public function handle($request, Closure $next)
{
    $linkId = $request->route('id');     // <-- reads the ROUTE parameter
    $user = Auth::user();

    $link = Link::find($linkId);

    if (!$link) {
        return abort(404);
    }

    if ($user->id != $link->user_id) {   // <-- ownership check, on the ROUTE id
        return abort(403);
    }

    return $next($request);
}
```

This middleware is attached to every per-link route in `routes/web.php`:

```php
Route::get ('/deleteLink/{id}',          [UserController::class, 'deleteLink'])->middleware('link-id');
Route::post('/studio/edit-link/{id}',    [UserController::class, 'editLink'])  ->middleware('link-id');
Route::post('/studio/button-editor/{id}',[UserController::class, 'editCSS'])   ->middleware('link-id');
Route::get ('/clearIcon/{id}',           [UserController::class, 'clearIcon']) ->middleware('link-id');
Route::get ('/upLink/{up}/{id}',         [UserController::class, 'upLink'])    ->middleware('link-id');
```

### The controllers act on the input parameter

Each handler derives the link id from `$request->id`, **not** `$request->route('id')`, and performs the operation with no further ownership check — e.g. `app/Http/Controllers/UserController.php`:

```php
public function deleteLink(request $request) {
    $linkId = $request->id;                       // input-sourced
    Link::where('id', $linkId)->delete();         // no user_id scope
    ...
}

public function editLink(request $request) {
    ...
    $linkId = $request->id;                       // input-sourced
    Link::where('id', $linkId)->update(['link' => $link, 'title' => $title, 'order' => $order, 'button_id' => $buttonId]);
    ...
}

public function editCSS(request $request) {
    $linkId = $request->id;                       // input-sourced
    Link::where('id', $linkId)->update(['custom_css' => $custom_css]);   // (icon/css)
    ...
}
// clearIcon() and upLink() follow the same $request->id pattern.
```

### Why the two ids can differ (verified against Laravel 9.52.21 source)

LinkStack 4.8.8 pins `laravel/framework` **v9.52.21**. In that version, the dynamic property accessor is:

```php
// Illuminate\Http\Request
public function __get($key)
{
    return Arr::get($this->all(), $key, fn () => $this->route($key));
}
```

`$this->all()` is built from the query string and the request body (`Illuminate\Http\Concerns\InteractsWithInput`); route parameters are **not** part of it. Therefore `$request->id` returns the **input** value when an `id` field is present in the query/body, and only falls back to `$this->route('id')` when it is absent. Consequently, for a request whose URL path is `…/5` but whose body/query also contains `id=9`:

- `$request->route('id')` → `"5"` (what `LinkId` middleware checks)
- `$request->id` → `"9"` (what the controller operates on)

The ownership gate and the mutation therefore apply to **different links**.

## Proof of concept (executed against an isolated loopback lab instance)

Setup: attacker account owns link `ATT` (e.g. `414508313`); victim account owns links `VIC_A`/`VIC_B` (e.g. `132282347` / `589819866`). Link ids are read from the victim's public page HTML — each button renders as `<a id="132282347" ...>` at `GET /@victim` — so no database access or enumeration is needed. The attacker is authenticated as a normal `role=user` account and uses their own session cookie and CSRF token (the request is first-party, so CSRF is not a barrier).

Delete the victim's link (GET — attacker's own id in the path passes the middleware; the victim id in the query string is what the controller deletes):

```
GET /deleteLink/414508313?id=589819866
Cookie: <attacker session>
```

Silently repoint the victim's link to an attacker-controlled destination (POST):

```
POST /studio/edit-link/414508313
Cookie: <attacker session>
Content-Type: application/x-www-form-urlencoded
X-XSRF-TOKEN: <attacker's own decoded XSRF-TOKEN cookie>

id=132282347&link=https%3A%2F%2Fexample.com&title=CHANGED-BY-ATTACKER&button=custom&order=0
```

Notes on request shape (none are security controls — they only satisfy the endpoint's own protocol/schema): the edit handler writes `order` into a `NOT NULL` column, so `order=0` must be present (omitting it yields HTTP 500 — whose error text already shows `update ... where "id" = 132282347`, i.e. the middleware was already traversed); `button` must name a seeded button (`custom`) for `button_id` to resolve; and the token is sent in `X-XSRF-TOKEN` with the URL-decoded `XSRF-TOKEN` cookie value (Laravel's encrypted CSRF cookie).

After these requests, victim link `589819866` is deleted and `132282347` points at the attacker's URL, while the attacker's own link is untouched (the attacker modifies/destroys the victim's link in place — it is not transferred to the attacker).

## Impact

- **Cross-user link hijacking:** an attacker rewrites the destination URL of any link on the platform, turning trusted users' bio pages into phishing/malware delivery — the most damaging case, since the victim's audience sees a legitimate page.
- **Defacement / data loss:** arbitrary deletion of any user's links and icons, arbitrary reordering, and injection of `custom_css` into any user's link.
- Affects every authenticated user against every other user; self-service registration makes the precondition trivial in typical deployments.

## Remediation

Make the authorization layer and the business-logic layer read the link id from the **same trusted source**. Any of:

- Have the controllers use `$request->route('id')` (or a route-model-bound `Link $link` argument) instead of `$request->id`; and/or
- Scope every mutation to the owner, e.g. `Link::where('id', $id)->where('user_id', Auth::id())->...` — the codebase already does exactly this in `sortLinks()` in the same controller, which is therefore **not** affected and serves as the correct pattern.

## Validation (dynamic, isolated lab)

Confirmed against the official `linkstackorg/linkstack:v4.8.8` image, published on loopback only (`127.0.0.1:8080`), on 2027-01-02 (UTC). Stack: Apache 2.4.69, PHP 8.3.36, SQLite, Laravel 9. Two normal `role=user` accounts were created via self-service registration (installer default `Enable registration = Yes`) and approved by the admin (the image default `MANUAL_USER_VERIFICATION=true` makes new accounts start pending).

| Test | Request | Result |
|---|---|---|
| Control — delete, victim id in **path** | `GET /deleteLink/132282347` | **403** (middleware blocks); link intact |
| Control — edit, victim id in **path** | `POST /studio/edit-link/132282347` (body `id=414508313…`) | **403**; nothing changed |
| Bypass — delete (5a) | `GET /deleteLink/414508313?id=589819866` | **302 → /studio/links**; victim link `589819866` deleted |
| Bypass — edit (5b) | `POST /studio/edit-link/414508313` (body `id=132282347…&order=0`) | **302**; victim link `132282347` → `title=CHANGED-BY-ATTACKER`, `link=https://example.com`, `user_id` still `860283` |

The 403 (victim id in path) versus 302 + persisted DB change (victim id in query/body) contrast isolates the root cause to the parameter-source mismatch, not a missing middleware. The victim's public page (`GET /@victim`) afterwards rendered only the attacker-set link, and the attacker's `/studio/links` still listed only the attacker's own link (confirming in-place modification, not transfer). Observed nuance: link ids in 4.8.8 are random 9-digit values (not sequential), but are exposed verbatim in the victim's public HTML, so no enumeration is required. Instance torn down with `docker compose down -v`.

## Novelty / prior art

A separate, already-published VulDB entry, **CVE-2026-7502**, covers an authorization bypass in the **`saveLink`** function — a distinct endpoint that has no `link-id` middleware and reads `$request->linkid`. The issue described here is a different defect: the `link-id` ownership middleware exists and is applied, but is **defeated** by the route-vs-input parameter-source mismatch across `editLink`/`deleteLink`/`editCSS`/`clearIcon`/`upLink`. No published CVE/GHSA describes this middleware bypass. LinkStackOrg/LinkStack has 0 GitHub Security Advisories.

## Disclosure

- Discovered: 2027-01-01, by Enzo Lenzi (handle **11Lnz**).
- Dynamically validated: 2027-01-02 (isolated loopback lab, official v4.8.8 image).
- Target: LinkStackOrg/LinkStack, v4.8.8.
- Reporting path: VulDB (LinkStack operates no CNA).
- CVE/VulDB ID: _pending submission._
