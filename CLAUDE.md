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
- `MustUse` moves the whole plugin folder into `mu-plugins/pixelated-origin-lock/` (plus a one-line loader file, since WordPress only loads top-level mu-plugin files) and back to Plugins. The old folder is deleted at shutdown; symlinked installs are refused; it never deletes a folder that is not a copy of this plugin, and only removes its own loader (marker check). The main file returns early if already loaded, and `Uninstaller::run` keeps the settings while the must-use copy is running. Tests use temp folders (`MustUse::$mu_dir_override`, `$plugins_dir_override`, `$source_override`).
- The .htaccess block carries a `# Last updated:` line; compare rules with `Htaccess::contains_rules()` / `normalize()`, never raw `strpos`.
- Anything that rewrites .htaccess must respect `Pause::active()`.
