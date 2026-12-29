# Pixelated Origin Lock for Cloudflare®

A WordPress plugin that only allows requests that come through Cloudflare. Everything else (bots scanning your server's IP address directly, attackers bypassing your Cloudflare firewall) gets a **403 Forbidden**.

Plugin slug: `pixelated-origin-lock` · Requires WordPress 6.5+ and PHP 8.1+.

## How it works

You choose **how** Cloudflare traffic is recognised and **where** it is enforced. The setup wizard recommends the best combination for your server and explains each option's pros and cons.

The two checks can be used on their own or together. **Both together is recommended** (when the server sees Cloudflare's real addresses): a request must come from a Cloudflare IP address *and* carry the secret header, so the key alone is not enough to reach the server and other Cloudflare customers cannot get through.

| | Secret header (key) | Cloudflare IP addresses |
|---|---|---|
| **How** | Cloudflare adds a secret header (`X-Origin-Auth` by default) via a Request Header Transform Rule | Only Cloudflare's published IP ranges are allowed |
| **Strength** | Only *your* Cloudflare zone knows the key | Any Cloudflare customer can reach your origin |
| **Works with LiteSpeed "Use Client IP in Header" / mod_remoteip / load balancers** | Yes | No (detected and disabled, with an explanation) |

| | .htaccess (Apache / LiteSpeed) | WordPress (PHP) |
|---|---|---|
| **Protects** | Every file, including static files | Requests that load WordPress |
| **Cost of a blocked request** | Negligible | Starts PHP + database |
| **Servers** | Apache, LiteSpeed, OpenLiteSpeed (key only) | Any, including Nginx |

In .htaccess mode the WordPress check still runs as a backup and warns you if the server is ignoring `.htaccess`.

## Features

- **Setup wizard** that checks the server, detects Cloudflare, detects visitor-IP rewriting (LiteSpeed "Use Client IP in Header", mod_remoteip, load balancers), detects the server's own IP addresses (multiple, IPv4 and IPv6), and turns protection on safely.
- **Key management**
  - *Manual:* the plugin generates a 48-character key and shows step-by-step instructions for the Cloudflare dashboard.
  - *Automatic:* with a scoped Cloudflare API token (Transform Rules: Edit, Zone: Read, one zone), the plugin creates the header rule and **changes the key automatically**: every day by default, or any interval from 1 hour to 90 days (hours, days or weeks). The new key is accepted before Cloudflare starts sending it, and the old one keeps working for an hour, so a change can never lock visitors out. A failed Cloudflare update keeps the old key.
  - Only API tokens are accepted, never the Global API Key. Tokens are encrypted at rest, or can be set in `wp-config.php` with `PXOL_CLOUDFLARE_API_TOKEN`.
- **Cloudflare IP list**: bundled snapshot plus a weekly refresh from `api.cloudflare.com/client/v4/ips` (falling back to `www.cloudflare.com/ips-v4|v6`). Downloads must pass sanity checks; a drastic change waits for admin approval.
- **Lock-out protection**
  - Blocking is only turned on after a real request through Cloudflare is shown to pass.
  - After writing `.htaccess`, the site is tested and the file is rolled back on failure.
  - **Monitor mode** logs what would be blocked without blocking.
  - Deactivating the plugin removes the `.htaccess` rules. If they were already removed by hand, there is nothing to do. If the file can't be changed, deactivation stops and explains how to remove them by hand (or lets you deactivate anyway).
  - Emergency switch: `define( 'PXOL_EMERGENCY_DISABLE', true );` in `wp-config.php`.
  - WP-CLI: `wp origin-lock off`.
- **Self-repair with alerts**: if the `.htaccess` rules are removed or edited by something else, the hourly check puts them back, shows a dashboard notice and emails everyone who can manage the plugin (the chosen users/roles, or all administrators). At most one email per problem every six hours; can be turned off in Settings. Filter: `pxol_alert_recipients`.
- **.htaccess debug mode** (Settings > .htaccess): to find what keeps changing `.htaccess`, turn it on and the next self-repair email attaches a copy of the file as it was before the fix. Origin Lock's keys (current, new and previous) are replaced with labels and any other header-check values are removed; the rest of the file is sent as it is, so the email is HTML with a red box asking to turn the mode off, it shows on the dashboard while on, and it turns itself off after 7 days. Only applies when blocking in `.htaccess` (never on Nginx or with blocking inside WordPress). Line-ending changes (CRLF) are no longer reported as edits.
- **Changelog on the dashboard**: every release's changes, with the ones likely to affect you marked. After an update a dashboard message lists what changed and links to it. Written once, in `readme.txt` (bold items are highlighted).
- **Menu count**: the Origin Lock admin menu shows a count bubble (like plugin updates) when dashboard messages are waiting.
- **Key only sent to this site**: the Cloudflare header rule matches the site's exact hostnames (site and WordPress address, each with its `www.`/bare counterpart), so other servers on the same domain never receive the key. The list is editable in Settings; filter `pxol_default_rule_hosts`.
- **Locked for other administrators** (when Settings > Access names chosen users or roles): Origin Lock stays on everyone's Plugins screen, but other administrators see "Managed by ..." (role names and people's first and last names, never login usernames) in place of its links. They cannot deactivate it (single, bulk or REST API), update it, replace it by uploading a zip, change its automatic updates or open it in the plugin file editor. Automatic updates still run, and the Access tab recommends turning them on. This works inside WordPress; file, database or WP-CLI access can still change the plugin. A must-use loader left by 0.5.0 is removed automatically.
- **Pause instead of deactivating**: pause blocking for 10 or 30 minutes, 1, 2, 4, 6, 12 or 24 hours, or until resumed (dashboard, the deactivation dialog, or `wp origin-lock pause --minutes=30` / `resume`). The `.htaccess` rules are removed while paused and put back automatically; requests that would have been blocked are logged.
- **Deactivation choices**: clicking Deactivate offers a pause first, then whether to remove the `.htaccess` rules (default) or keep blocking while the plugin is off. The default for bulk and WP-CLI deactivation is a setting. Only people who manage the plugin can deactivate it.
- **Guided uninstall**: deleting the plugin removes the `.htaccess` rules, the Cloudflare rule it created, its log table, options, scheduled tasks and temporary values. If anything is left that only you can remove (a header rule you created in Cloudflare, the API token used for automatic keys, lines in `wp-config.php`, rules it could not remove from `.htaccess`), deletion stops and lists those steps with an "I have done these steps" button. With WP-CLI, run the delete again with `PXOL_UNINSTALL_CONFIRMED=1`.
- **Timestamped rules**: the `.htaccess` block records when it was last written (`# Last updated: 2026-12-14T11:05:00+11:00`, ISO 8601 in the site's time zone). It only changes when the rules do.
- **Safe .htaccess editing**: rules go at the very top, the file is backed up before every change, read-only files are made writable temporarily and their permissions put back, and conflicting `Require all granted` lines are flagged. If it still can't be written, the problem and fix are explained in plain language and the rules are shown for manual copying.
- **Cloudflare SSL/TLS mode**: with the optional Zone Settings Read token permission, the plugin reads Cloudflare's encryption mode (Off, Flexible, Full, Full (strict)) daily, combines it with the origin certificate check, and explains how to switch to "Full (strict)" when the certificate supports it.
- **Cloudflare activity** (Origin Lock > Cloudflare activity): exact counts of requests Cloudflare blocked and challenged (24 hours, 7 days), the kinds of blocks for a WordPress site (logins/admin/uploads/API, probes for private files, known attacks, other), top paths, rules and countries from Cloudflare's sampled Security Events, and the latest blocks. "Why was this blocked?" looks up a Ray ID (up to 30 days back, the last 7 days first) and explains which Cloudflare feature acted and what to do. Read-only GraphQL Analytics queries with the optional Zone > Analytics > Read permission; one query per refresh, cached for 15 minutes in `pxol_activity`; reads visitors' IP addresses only with the `visitor_ips` setting (off by default). Charts: the split of all requests over 7 days, blocked requests per day (14 days, Cloudflare and Origin Lock), blocked and challenged per day, and blocked requests per hour (7 days); which Cloudflare features stopped the requests (a pie with a breakdown). Kinds, paths, countries, rules and features filter the "Latest" table; the tables and the logs download as CSV. Plain HTML/CSS (`Admin\ColumnChart`), each with a screen-reader table. The dashboard widget shows Cloudflare's 24-hour block count and the 14-day chart.
- **Cloudflare security checks** (dashboard card, `Cloudflare\SecurityChecks`): read daily and on "Check now": Always Use HTTPS, minimum TLS version, HSTS (Zone Settings Read); whether enabled custom rules mention `wp-login`/`xmlrpc` (Zone WAF Read; expressions are scanned, never stored); blocks on the admin or uploads from Cloudflare activity; and Security Insights findings (Zone Security Center Insights Read), with plain-language copy for common classes and Cloudflare's own text otherwise. Each finding links to the Cloudflare page where it is fixed and to Cloudflare's own recommendation (its `resolve_link`, or Security Insights). Statuses: Needs a look, Optional, OK, Not checked (missing permission). Hide a check that does not apply (`pxol_hidden_checks`); hiding works without reloading the page.
- **Token permissions** (Settings > Key and Cloudflare, `Cloudflare\TokenPermissions`): every permission the API token can have, what it is for, whether it works (from the last read that needed it) and the steps to add a missing one, with "Check permissions". Every missing-permission message links here.
- **Menu count**: the number on the Origin Lock menu counts only the messages at the top of the dashboard (`Admin::top_messages()`), never the setup prompt or cards lower down.
- **Plain-language errors**: every foreseeable problem (no outgoing internet access, DNS/SSL/timeout failures, invalid or IP-restricted tokens, missing permissions, unwritable files, rules ignored by the server and more) has an explanation and fix steps. Unknown errors are logged with full detail and shown with a log reference number.
- **Logging** to a database table at configurable detail, with automatic purging (default 30 days). Blocked-request logging is rate-limited so an attack can't fill the database.
- **Access control**: limit the plugin to specific users and/or roles. You can't remove yourself, and access falls back to administrators if the list stops matching anyone.

## WP-CLI

```
wp origin-lock status
wp origin-lock off
wp origin-lock rotate
wp origin-lock refresh-ips
wp origin-lock purge [--days=<days>]
```

## Abilities API (AI assistants and MCP)

On WordPress 6.9 and later the plugin registers abilities in the `pixelated-origin-lock` category. AI assistants connected through the [WordPress MCP Adapter](https://github.com/WordPress/mcp-adapter), and REST API clients (`/wp-json/wp-abilities/v1/`), can then use them. Only people allowed to manage the plugin ("Who can manage") can run them. On WordPress 6.5–6.8 nothing is registered.

| Ability | What it does | Annotations |
|---|---|---|
| `pixelated-origin-lock/get-status` | Protection mode, problems, pause, key, blocked requests in the last 24 hours, SSL/TLS mode and origin certificate, automatic updates, who manages it | read-only |
| `pixelated-origin-lock/run-checks` | Checks the origin certificate and reads the SSL/TLS mode and security checks again, then returns the status | idempotent |
| `pixelated-origin-lock/get-log` | Recent log entries, newest first; filter by `level`, `channel`, `search`, `limit` (1–100) | read-only |
| `pixelated-origin-lock/get-cloudflare-activity` | What Cloudflare blocked: counts, kinds, top paths, rules, countries and features, latest blocks with Ray IDs | read-only |
| `pixelated-origin-lock/lookup-ray-id` | Explains why Cloudflare blocked the request with this `ray_id` | read-only |
| `pixelated-origin-lock/get-security-checks` | The Cloudflare security checks from the last check, with status, link and whether hidden, and the API token's permissions | read-only |
| `pixelated-origin-lock/pause` | Pauses blocking for `minutes` (10, 30, 60, 120, 240, 360, 720, 1440, or 0 until resumed) | destructive |
| `pixelated-origin-lock/resume` | Ends a pause | idempotent |
| `pixelated-origin-lock/rotate-key` | Changes (rotates) the key through the Cloudflare API (automatic key only) | |
| `pixelated-origin-lock/set-auto-updates` | Turns automatic updates for the plugin on or off (`enabled`) | idempotent |
| `pixelated-origin-lock/set-htaccess-debug` | Turns .htaccess debug mode on (for 7 days) or off (`enabled`); only when the blocking location is `.htaccess` | destructive, idempotent |

Errors come back as `WP_Error` with a `pxol_<code>` code, a plain-language message and the fix steps in `data.fix`. To turn the abilities off: `add_filter( 'pxol_abilities_enabled', '__return_false' );`.

## Development

Requires PHP 8.1+, Composer and MySQL/MariaDB.

```bash
composer install
composer lint     # WordPress Coding Standards
composer test     # creates the test DB via bin/test-db.sh, then runs PHPUnit
bin/build-zip.sh  # builds build/pixelated-origin-lock.zip for installation
```

The code lives in `includes/` (PSR-4, namespace `Pixelated\OriginLock`). Multisite is planned for a later phase: option access goes through `Support\Store` so network-wide storage can be added in one place, and network activation is refused with an explanation for now.

## Roadmap

- Opt-in reporting of unexpected errors to Pixelated. The `pxol_unexpected_error` action already fires with the log entry ID and exception.
- Multisite support.

## Copyright and licence

Copyright (C) 2026 Pixelated (https://pixelated.com.au), Australian Business Number (ABN) 63 404 386 031. All of the plugin's code is owned by Pixelated.

Released under the GNU General Public License, version 3 or (at your option) any later version. See [LICENSE](LICENSE).

---

Cloudflare® is a registered trademark of Cloudflare, Inc. This plugin is not made, endorsed or supported by Cloudflare, Inc.
