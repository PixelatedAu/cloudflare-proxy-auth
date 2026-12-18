# Pixelated Origin Lock for Cloudflare

WordPress plugin that blocks requests not coming through Cloudflare. Main file: `pixelated-origin-lock.php`; classes in `includes/` (PSR-4, namespace `Pixelated\OriginLock`); text domain and slug `pixelated-origin-lock`; option/hook prefix `pxol_`. PHP 8.1+, WordPress 6.5+. Built to WordPress.org guidelines.

## Commands

- `composer install` — dev tools (PHPCS + WPCS, PHPUnit, WordPress core and test library)
- `composer lint` / `composer lint:fix` — WordPress Coding Standards
- `composer test` — starts the local MariaDB test database (`bin/test-db.sh`), then runs PHPUnit
- `bin/build-zip.sh` — installable zip in `build/`

Tests live in `tests/` as `*Test.php`, extend `Tests\TestCase` (HTTP is mocked through `pre_http_request`; `.htaccess` goes to a temp file). Run as root in cloud sessions with `COMPOSER_ALLOW_SUPERUSER=1`.

## Conventions

- Every user-facing failure is an `Errors\OriginLockException` with a code from `Errors\ErrorCatalog` (title, explanation, fix steps). Add a catalogue entry for any new code; `MiscTest::test_all_used_codes_exist` enforces it.
- Read/write options only through `Support\Store` (multisite is a future phase).
- Never enable blocking without a verified path through Cloudflare (`Configurator::apply`), and never write .htaccess without a backup and self-test.
- Opt-in error reporting is a future phase; it should hook `pxol_unexpected_error`.
- Abilities API (MCP) support lives in `Abilities` and is registered only when `wp_register_ability()` exists. New user-facing actions should get an ability too, with the plugin's own permission check (`Access::current_user_can()`) and accurate `readonly`/`destructive` annotations.
- Restricting access (`Access::restricted()`) limits what other administrators can do on the Plugins and Updates screens: `Access::protect_plugin()` (map_meta_cap for deactivate/activate) and `Admin\PluginsScreen` ("Managed by" label from `Access::managers_label()`, which never shows login usernames; update row; upgrade, auto-update and editor guards). Background automatic updates and WP-CLI are never held back. `AutoUpdates` reads and sets WordPress's `auto_update_plugins` for this plugin. `MuLoader` only removes the 0.5.0 must-use loader (marker check; tests use `MuLoader::$dir_override`).
- The .htaccess block carries a `# Last updated:` line; compare rules with `Htaccess::contains_rules()` / `normalize()`, never raw `strpos`.
- Anything that rewrites .htaccess must respect `Pause::active()`.
- `method` is `key`, `ip` or `both` (both checks must pass). Test with `Settings::uses_key()` / `uses_ip()`, never compare to `METHOD_KEY`/`METHOD_IP` directly; forms post ticked checks as `pxol[method][]` (`Settings::method_from_parts()`). Key-only and IP-only .htaccess output must stay byte-identical, or updates trigger self-repair emails.
- `HtaccessDebug` attaches the pre-repair .htaccess (via `redact()`) to the self-repair email; it is time-limited (`htaccess_debug_until`, never a posted setting) and only applies with the .htaccess layer.
- Automatic rotation: `rotate_daily` is the on/off switch (old name kept so saved settings carry over); the interval is `rotate_every` + `rotate_unit` (hours/days/weeks, 1 hour to 90 days, `Settings::rotation_valid()` / `rotation_seconds()` / `rotation_label()`). Never shorter than an hour: rotation runs from the hourly task and the old key's grace period is an hour.
- Release notes live only in readme.txt's changelog; `Changelog` parses it for the dashboard card and the `plugin_updated` notice (shown once per update, never on a fresh install; `pxol_version` records the last version run). Start an item with bold text (`* **Changed:** ...`) to mark it "Affects you": things people will see or need to act on. `ChangelogTest` fails if the newest entry is not the plugin version.
- Every source file's header carries `@copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)` and `@license GPL-3.0-or-later` (the main file has the full GPL notice; JS/CSS/shell have a one-line comment). Add them to new files. Never edit LICENSE (the verbatim GPL text).
- The product name is written "Cloudflare®" where shown to people, but never in the .htaccess block (`Rules::GENERATED_BY`, which must not change) or `MuLoader`'s marker.
- Cloudflare activity (`Cloudflare\Activity`, `Cloudflare\BlockExplainer`, `Admin/views/activity.php`) is read-only: GraphQL Analytics through `ApiClient::graphql()` with the optional Zone > Analytics > Read permission (`cf_analytics_permission` when missing). Never query or store visitors' IP addresses (`clientIP`). One query per refresh, at most every 15 minutes (`Activity::MAX_AGE`); the snapshot belongs to one zone and is deleted with the token. A missing permission is shown on that page only, not in the menu count. Ray ID lookups render through `View::ray_result()`, both for `?ray=` (no JavaScript) and the pop-up (`wp_ajax_pxol_lookup_ray`, a native `<dialog>`; `.pxol-ray-link` rows in "Latest" are the list its arrows step through).
- Cloudflare security checks (`Cloudflare\SecurityChecks`, `View::security_checks_card()`) read optional permissions with `ApiClient::read_optional()`: a missing permission is a "Not checked" row, never an error or a count. Insight classes our own checks cover (`COVERED`) are skipped only when that check is shown. Findings link to the fixing page and to Cloudflare's `resolve_link` (only Cloudflare hosts, `resolve_link()`) or Security Insights (`INSIGHTS_URL`, account level; the zone's Security pages do not list findings). Hide/Show works through `wp_ajax_pxol_check_visibility`, which answers with the re-rendered card. Never store custom rule expressions.
- Token permissions: `Cloudflare\TokenPermissions` is the one list of permissions (also the order of `DashboardLinks::token_template()`); `View::token_permissions_card()` on Settings > Key and Cloudflare (`#pxol-permissions`) holds the only step-by-step directions. Any message about a missing permission links there (`TokenPermissions::link()`, or `'link' => 'permissions'` in an `ErrorCatalog` entry) instead of giving its own steps.
- Place names in changelog items, error steps and connection-check messages ("Settings > Key and Cloudflare", "Origin Lock > Cloudflare activity", "Token permissions (Settings > Key and Cloudflare)") become links through `View::place_links()`; write them exactly so, and readme.txt stays plain text.
- `Admin::top_messages()` is what the top of the Origin Lock dashboard shows, and `Admin::attention_count()` (the menu bubble) counts it, except the setup prompt. Only messages at the top count; cards lower down (security checks, the SSL permission hint) never do.
