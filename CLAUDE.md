# Cloudflare Proxy Auth

WordPress plugin. Main file: `cloudflare-proxy-auth.php`, namespace `CloudflareProxyAuth`, text domain `cloudflare-proxy-auth`. PHP 8.1+, WordPress 6.5+.

## Commands

- `composer install` — dev tools (PHPCS + WPCS, PHPUnit, WordPress core and test library)
- `composer lint` / `composer lint:fix` — WordPress Coding Standards
- `composer test` — starts the local MariaDB test database (`bin/test-db.sh`), then runs PHPUnit

Tests live in `tests/` as `*Test.php` and extend `WP_UnitTestCase`. Run as root in cloud sessions with `COMPOSER_ALLOW_SUPERUSER=1`.
