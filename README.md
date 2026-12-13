# cloudflare-proxy-auth
WordPress plugin providing authentication for sites behind Cloudflare.

## Development

Requires PHP 8.1+, Composer and MySQL/MariaDB.

```bash
composer install
composer lint   # WordPress Coding Standards
composer test   # creates the test DB via bin/test-db.sh, then runs PHPUnit
```
