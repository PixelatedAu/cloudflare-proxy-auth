=== Pixelated Origin Lock for Cloudflare ===
Contributors: pixelated
Tags: cloudflare, security, firewall, origin, htaccess
Requires at least: 6.5
Tested up to: 7.2
Requires PHP: 8.1
Stable tag: 0.1.0
License: GPLv3 or later
License URI: https://www.gnu.org/licenses/gpl-3.0.html

Only allow requests that come through Cloudflare. Everything else gets a 403.

== Description ==

If someone finds your server's real IP address, they can skip Cloudflare's firewall, bot protection and DDoS protection entirely. This plugin closes that gap: requests that did not come through your Cloudflare setup are refused.

* Recognise Cloudflare traffic by a secret header (recommended) or by Cloudflare's IP ranges.
* Block in .htaccess (Apache, LiteSpeed) or inside WordPress (any server).
* Setup wizard with server detection and recommendations.
* Optional automatic key management and daily rotation through the Cloudflare API.
* Monitor mode, live self-tests and automatic rollback so you cannot lock yourself out.
* Plain-language explanations for every error, detailed logs with automatic purging, and per-user access control.

== External services ==

This plugin connects to Cloudflare, Inc. services:

* **Cloudflare IP list** (https://api.cloudflare.com/client/v4/ips, https://www.cloudflare.com/ips-v4 and https://www.cloudflare.com/ips-v6): downloaded weekly to keep the list of Cloudflare addresses current. No site data is sent.
* **Cloudflare trace** (https://www.cloudflare.com/cdn-cgi/trace): requested during setup checks to find your server's public outgoing IP address. No site data is sent.
* **Cloudflare API** (https://api.cloudflare.com): only if you enable automatic key management. Your API token, zone ID, site hostnames and the generated key are sent to create and update one Request Header Transform Rule in your account.

Cloudflare terms: https://www.cloudflare.com/website-terms/ — Privacy policy: https://www.cloudflare.com/privacypolicy/

== Frequently Asked Questions ==

= I locked myself out. What now? =

Add `define( 'PXOL_EMERGENCY_DISABLE', true );` to wp-config.php. If .htaccess blocking was on, also delete the block between `# BEGIN force all traffic through Cloudflare` and `# END force all traffic through Cloudflare` in .htaccess. With WP-CLI, run `wp origin-lock off`.

= What happens if something removes the .htaccess rules? =

Once an hour the plugin checks that its rules are in place. If they were removed or edited, it puts them back, shows a notice and emails the people who manage the plugin (at most once every six hours per problem). To turn protection off on purpose, use "Turn off" on the dashboard rather than editing the file.

= How do I remove everything? =

Deactivate the plugin (this removes the .htaccess rules), then delete it from the Plugins screen. Deleting removes its database table, settings, keys, stored token, scheduled task and the Cloudflare rule it created. A Cloudflare rule you created by hand, and any constants you added to wp-config.php, have to be removed by you.

= Does it work with LiteSpeed's "Use Client IP in Header"? =

Yes, with the secret header method. The plugin detects that setting and explains why the IP method cannot be used with it.

== Changelog ==

= 0.1.0 =
* First release.
* Generated .htaccess rules carry a "do not edit" warning.
* Email alerts when the .htaccess rules have to be restored.
* Header rule covers www and non-www hostnames by default.
* Deactivation explains what to do if the rules cannot be removed.
