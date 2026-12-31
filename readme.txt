=== Pixelated Origin Lock for Cloudflare® ===
Contributors: pixelated
Tags: cloudflare, security, firewall, origin, htaccess
Requires at least: 6.5
Tested up to: 7.2
Requires PHP: 8.3
Stable tag: 0.11.0
License: GPLv3 or later
License URI: https://www.gnu.org/licenses/gpl-3.0.html

Only allow requests that come through Cloudflare®. Everything else gets a 403.

== Description ==

If someone finds your server's real IP address, they can bypass the Cloudflare® firewall, bot protection and DDoS protection entirely. This plugin closes that gap: requests that did not come through your Cloudflare® setup are blocked.

* Recognise Cloudflare® traffic by a secret header, by the Cloudflare® IP ranges, or both together (recommended).
* Block in .htaccess (Apache, LiteSpeed) or inside WordPress (any server).
* Setup wizard with server detection and recommendations.
* Optional automatic key management through the Cloudflare® API: the key is changed every day by default, or at an interval you choose.
* Activity: see what Cloudflare® blocked on your site and why, and look up the Ray ID™ from a Cloudflare® block page.
* Cloudflare® security checks: HTTPS settings, login protection and the findings from Cloudflare® Security Insights, in plain words, with steps to fix them.
* Checks with other plugins: whether your other security plugins see visitors' own addresses behind Cloudflare®, and which outside tools connect to the site.
* Monitor mode, live self-tests and automatic rollback so you cannot lock yourself out.
* Plain-language explanations for every error, a detailed log that deletes old entries automatically, and per-user access control.
* On WordPress 6.9+, AI assistants (through the WordPress Abilities API and MCP) can check the status, read the log, run the checks, pause or resume blocking, change the key, and turn automatic updates or .htaccess debug mode on or off, for people allowed to manage the plugin.

Cloudflare®, Ray ID™, API Shield® and Cloudflare Tunnel™ are trademarks and/or registered trademarks of Cloudflare, Inc. in the United States and other jurisdictions. This plugin is not made, endorsed or supported by Cloudflare, Inc.

Copyright (C) 2026 Pixelated (https://pixelated.com.au), Australian Business Number (ABN) 63 404 386 031. Released under the GNU General Public License v3 or later.

== External services ==

This plugin connects to Cloudflare, Inc. services:

* **Cloudflare® IP list** (https://api.cloudflare.com/client/v4/ips, https://www.cloudflare.com/ips-v4 and https://www.cloudflare.com/ips-v6): downloaded weekly to keep the list of Cloudflare® addresses current. No site data is sent.
* **Cloudflare® trace** (https://www.cloudflare.com/cdn-cgi/trace): requested during setup checks to find your server's public outgoing IP address. No site data is sent.
* **Cloudflare® API** (https://api.cloudflare.com): only if you turn on automatic key management. Your API token, zone ID, site hostnames and the key are sent to create and update one Request Header Transform Rule in your account. If the token has the optional Analytics & Logs > Analytics > Read permission, the plugin also reads your domain's request counts and Security Events from the Cloudflare® GraphQL Analytics API (https://api.cloudflare.com/client/v4/graphql) for the Activity and Trends tabs, at most every 15 minutes, when you choose Refresh (at most once a minute) and when you look up a Ray ID™. It reads only the time, path, method, country, action, Cloudflare® feature, rule, response status, the name of the visitor's network and their browser's user agent, never query strings, and visitors' IP addresses only if you turn on Settings > Logging > Visitors' IP addresses (off by default). It keeps what it read in your site's database for 30 days (7 to 90, under Settings > Logging). With the optional App Security > Zone WAF > Read and App Security > Zone Security Center Insights > Read permissions it also reads, once a day and when you choose "Check now", your domain's security settings, the Cloudflare® Security Insights findings and whether your custom rules mention WordPress's login paths. When someone who manages the plugin opens a notable event on the Activity tab, the custom or rate limiting rule behind it is read and shown. Rules are never stored.

The plugin also keeps its own login record, in your site's database only: the time, account, country (as Cloudflare® reports it) and result of each login to an account on your site, for 30 days (1 to 365). It never records names that were tried and are not an account, and records IP addresses only if you turn on Settings > Logging > Visitors' IP addresses. Turn the record off under Settings > Logging, which also deletes it.

Cloudflare® terms: https://www.cloudflare.com/website-terms/ — Privacy policy: https://www.cloudflare.com/privacypolicy/

== Frequently Asked Questions ==

= I locked myself out. What now? =

Add `define( 'PXOL_EMERGENCY_DISABLE', true );` to wp-config.php. If .htaccess blocking was on, also delete everything from `# BEGIN force all traffic through Cloudflare` to `# END force all traffic through Cloudflare` in .htaccess, including those two lines. With WP-CLI, run `wp origin-lock off`.

= What happens if something removes the .htaccess rules? =

Once an hour the plugin checks that its rules are in place. If they were removed or edited, it puts them back, shows a notice and emails the people who manage the plugin (at most once every six hours per problem). To turn protection off on purpose, choose "Off" under "Change mode" on the Origin Lock dashboard rather than editing the file.

To find out what keeps changing the file, turn on ".htaccess debug mode" (Settings > .htaccess). The next email includes a copy of the file as it was before the fix, with Origin Lock's keys removed. The copy can hold other sensitive settings, so turn the mode off once you have found the cause; it turns itself off after 7 days.

= How do I remove everything? =

Deactivate the plugin, then delete it from the Plugins screen. Deleting removes the .htaccess rules, its database tables, settings, keys, stored token, scheduled tasks and the header rule it created in Cloudflare®. If something is left that only you can remove (a header rule you created in Cloudflare® by hand, the API token used for automatic keys, lines in wp-config.php), deletion stops and lists the steps, with a button to finish once they are done.

= I need to troubleshoot. Do I have to deactivate the plugin? =

No. Pause blocking from the Origin Lock dashboard (or from the dialog that appears when you click Deactivate) for 10 minutes up to 24 hours, or until you resume it. Blocking turns itself back on when the time is up.

= Can another administrator turn it off? =

If you choose who can manage Origin Lock (Settings > Access), other administrators cannot see its pages. They still see it on the Plugins screen, with "Managed by" and the people or roles you chose, but cannot deactivate, update, replace or edit it. Turn on automatic updates on the same tab so new versions still arrive when none of those people are around. This works inside WordPress: someone with access to the server's files, the database or WP-CLI can still change the plugin.

= Can an AI assistant check or manage it? =

Yes, on WordPress 6.9 or later. The plugin registers abilities through the WordPress Abilities API: get the status, run the checks, read the log, pause or resume blocking, change the key, and turn automatic updates on or off. An assistant connected through the WordPress MCP Adapter can use them, but only while signed in as someone allowed to manage the plugin. Pausing is marked as destructive, so assistants ask before doing it. To turn the abilities off, add `add_filter( 'pxol_abilities_enabled', '__return_false' );` to a small plugin or your theme's functions.php.

= Does it work with LiteSpeed's "Use Client IP in Header"? =

Yes. LiteSpeed puts the visitor's address in place of the Cloudflare® address, but keeps the original in PROXY_REMOTE_ADDR. The plugin confirms this during its checks, so you can still use both checks (secret header and Cloudflare® IP address). The IP check then happens in WordPress, and when the blocking location is .htaccess, .htaccess checks the secret header. Set "Use Client IP in Header" to "Trusted IP Only" with the Cloudflare® addresses trusted, not "Yes".

== Changelog ==

= 0.11.0 =
* **New:** the security checks help you fix what they find. "What to do" explains the common findings: whether you need it, what to be careful with, the steps in Cloudflare® and how to undo them.
* **New:** three findings can be fixed from Origin Lock > Checks: publishing a security.txt file, turning on Always Use HTTPS and refusing TLS versions older than 1.2. You see what will change before you apply it, and you can undo it. The token the plugin keeps stays read-only for these settings; a change uses a temporary token that the plugin deletes after an hour.
* **New:** a reminder a month before your security.txt file expires.
* **Changed:** findings the plugin knows nothing about are marked "Cloudflare® suggests" instead of "Needs a look", unless Cloudflare® rates them critical. Findings that may need a paid plan say so.
* New: the get-security-checks ability includes the steps for each check. AI assistants can read them but cannot apply a fix.
* **Changed:** the security checks no longer list Argo Smart Routing. It makes a site faster, not safer, and costs extra.

= 0.10.0 =
* **New:** Settings > Other plugins checks how Origin Lock works with Wordfence and Kadence Security. The main check is whether each one sees your visitors' own addresses. Behind Cloudflare® they can see a shared Cloudflare® address instead, so blocking one attacker can lock out real visitors. Each problem comes with directions and a link to the right setting. Origin Lock only reads; it changes nothing in other plugins.
* **New:** the same page lists the outside tools connected to this site (ManageWP, MainWP and Jetpack), what each relies on, and how many people have application passwords. It also warns when requests reach WordPress from the server itself, as with Cloudflare Tunnel™ or a local proxy, because Origin Lock cannot tell visitors apart in that setup.
* **New:** visitors' IP addresses, if you want them (Settings > Logging, off by default). They appear under Latest, Logins, Notable events and Ray ID™ lookups and in the CSV files, with a filter and a "Top IP addresses" list on Trends. Only people who manage Origin Lock see them. Turning the setting off deletes them. A notable event also says when an account on your site signed in from the same address.
* **New:** the browser or tool behind each request, such as "Chrome 143 on Windows" or "curl", under Latest and Ray ID™ lookups, with a filter and a "Top browsers and tools" list on Trends.
* **New:** "See all", on a row of repeats under Latest, lists every request in it with its exact time.
* **New:** a chart above filtered requests under Latest shows when they were stopped.
* **New:** Refresh, next to Latest, asks Cloudflare® for new requests without reloading the page, at most once a minute. Your filters stay.
* **New:** "Hide this one" hides a notable event until it happens again. "Hide this and ones like it" still hides it for good.
* **Changed:** the CSV of Latest has columns for the network and user agent at the end.
* **Changed:** Origin Lock now needs PHP 8.3 or newer. Sites on an older version keep the version they have.
* New for developers: other plugins can add their own checks with the pxol_integrations filter.
* New ability: get-other-plugins (read-only), the same checks for AI assistants.

= 0.9.6 =
* **New:** Notable events, on Origin Lock > Activity: stopped requests that may have been a real person, or a service your site uses, instead of an attack. Open one to see why it was stopped, who it may have been and the signs behind that guess, what to check, and what to change if it was a mistake. Hide the ones that do not matter.
* **New:** when one of your own custom or rate limiting rules stopped a request, opening the event shows that rule as it is in Cloudflare® now, with the common ones put into plain words. The rule is read each time and never stored. It needs the optional App Security > Zone WAF > Read permission.
* **New:** a login record: the time, account, country and result of logins to accounts on your site. It never holds IP addresses, or names that are not an account. It helps tell your own people from attackers. Turn it off, or change how long it is kept, under Settings > Logging.
* **New:** "Latest" keeps the requests Cloudflare® lists for 30 days instead of 7. The list builds up from the day you update. Change the number of days under Settings > Logging; at most the newest 1,500 are kept.
* **Changed:** links from Trends to "Latest" show the last 7 days, like the lists they come from.

= 0.9.5 =
* **Changed:** the dashboard has tabs: Overview, Activity, Trends, Checks and Help. The Cloudflare® activity page is now part of it: single requests are on Origin Lock > Activity, charts and top lists on Origin Lock > Trends. Old links still work.
* **Changed:** the filters of "Latest" sit below the column they belong to, behind a Filters button. Each is a box to choose from or type in, and the filters in use are listed above the table with a button to remove each one and "Clear all".
* **Changed:** on phones and other narrow screens, "Latest" shows each request as a card with everything on it.
* **New:** with a filter on, "Latest" sums up what the requests have in common. Choose a path, rule, country or feature there to narrow them further.
* **New:** "Original Cloudflare® values", under each request and Ray ID™ lookup, shows what Cloudflare® recorded in its own words, to search for: the action, feature, rule and rule ID, response status, network name and browser user agent. The last four are read from now on.
* **New:** a map of requests stopped by hour on Origin Lock > Trends. Choose an hour to see its requests.
* **New:** the numbers for the last 7 days are compared with the 7 days before.
* The two daily charts are now one, the chart by hour is replaced by the map, and the "All requests" pie is now a percentage.

= 0.9.4 =
* **Fix:** very long paths, common in attacks, pushed the "What and why" and "Ray ID™" columns of "Latest" out of view on Origin Lock > Cloudflare® activity. Long paths now wrap.
* **New:** choose a kind, path, country, rule or Cloudflare® feature on Cloudflare® activity to see its requests under "Latest". "Latest" can now also be filtered by path, country, what happened, feature, rule and kind, and has a Country column.
* **New:** download the tables on Cloudflare® activity, and the logs, as CSV files. Filters apply to the download, and the lists are complete rather than the top ten.
* **Changed:** "Which Cloudflare® features stopped requests" is now a pie chart next to "Why was this blocked?". Choose it for the breakdown.
* **Changed:** under "Top rules", the link to more about a rule now follows its explanation, as the name shows its requests.
* Each table on Cloudflare® activity explains what it shows, and "Top addresses" is now "Top paths".
* **Changed:** clearer, consistent wording throughout. For example, the key is "changed" rather than "rotated", "Where to block" and "Blocking in" are now "Blocking location", and the lines in .htaccess are "the Origin Lock rules". Instructions name the exact page or button to use.
* The get-cloudflare-activity ability also returns the top Cloudflare® features.

= 0.9.3 =
* **Fix:** some plugins and tools change the spacing in .htaccess when they save the file (All-In-One Security removes the indentation, for example). Origin Lock took that for a change to its rules, put them back and sent an email. It now sees that the rules are the same, leaves them alone and notes it once in the log.
* **Fix:** if another tool had added spaces around the lines that mark the Origin Lock rules in .htaccess, deactivating, pausing or deleting Origin Lock could leave the rules behind without saying so. They are now removed, and if the line that ends them is missing, you are told what to delete.
* **Removed:** the optional Account WAF Read permission and the tags it added under Top rules. It gave the token access to your whole Cloudflare® account for very little extra detail. If you added it to your API token for Origin Lock, you can take it off again. The explanations and links under Top rules stay.

= 0.9.1 =
* **New:** "Top rules" on Origin Lock > Cloudflare® activity explains each rule: what it protects against in plain words, and which rules are your own. The name of a rule links to more about it: the Cloudflare Radar page for its CVE number, the Cloudflare® documentation, or your own rules in Cloudflare®.
* New, optional: Cloudflare® tags (such as "WordPress") on managed rules. Reading them needs the Account WAF Read permission, which covers your whole Cloudflare® account, so it is never pre-filled or reported as missing. Token permissions (Settings > Key and Cloudflare®) shows how to add it.
* The get-cloudflare-activity ability returns the same explanations.

= 0.9.0 =
* **New:** Settings > Import/Export copies Origin Lock settings from one site to another, which helps when you look after several sites on the same hosting. Download the export file (or copy it as text), then upload or paste it on the other site. Before anything changes, you see each group of settings (Method, Key and Cloudflare® IPs, Access, Email alerts, Logging, Deactivation) with what the site has now and what the file has, and tick the groups to import ("Select all" ticks them all).
* **New:** security settings are never exported or imported: the Cloudflare® API token, the secret key, the Cloudflare® domain and account, server addresses and whether protection is on. An import never turns protection on or off, and a file holding anything Origin Lock does not export (a protection mode, a key or a token, for example) is rejected as a whole.
* **New:** Access settings are matched by role and by email address, using only administrator-level roles and administrators on the new site. If the imported list would leave you out, you are added to it so you keep access.
* **Changed:** on Origin Lock > Cloudflare® activity, the expand button now opens a table across the whole window, not just taller. "Latest" can be sorted by When, Request or What and why, and filtered by time, request and what happened; its pages (First 1 2 … 15 16 Last) change without reloading. On a phone, "Latest" is at most as tall as the screen and Ray ID™ values are shortened (a6…a2) so the table fits.
* **Changed:** Settings > Access only lists administrator-level roles (those with the "manage_options" capability, custom roles included), plus any role already chosen. With nothing chosen, everyone with that capability can manage Origin Lock.
* New ability: export-settings (read-only), the same file as the download.

= 0.8.8 =
* **Changed:** on Origin Lock > Cloudflare® activity, the tables under "What was blocked in the last 7 days" scroll on their own instead of making the page longer: the header row stays put while the rows scroll. A button on the right of each heading expands a table to the height of the window (full screen on a phone; press it again, or Escape on a phone, to go back). "Latest" now lists every blocked request Cloudflare® returned, 25 to a page.

= 0.8.7 =
* **Fix:** on Origin Lock > Cloudflare® activity, the percentages in the "Share" columns no longer spill into the next column in some browsers.
* Changed: the "Which Cloudflare® features stopped them", "Top addresses", "Top countries" and "Top rules" tables sit two to a row.

= 0.8.6 =
* **New:** when Origin Lock is managed by chosen people (Settings > Access), the other administrators can see what was blocked without changing anything. Their dashboard widget shows the blocked requests and the 14-day chart, and says who manages Origin Lock. Their Origin Lock menu opens Cloudflare® activity, read-only: no "Refresh now" and no links into Cloudflare®, with who manages Origin Lock at the top.
* **New:** Cloudflare® activity has charts: how all requests in the last 7 days split into blocked, challenged and let through; blocked requests per day for 14 days (Cloudflare® and Origin Lock); blocked and challenged per day; and blocked requests per hour for 7 days, where bursts of automated attacks stand out. The tables of what was blocked show each share as a bar, and a new table shows which Cloudflare® features stopped the requests. Challenged requests per day fill in over the days after updating.
* **Changed:** Origin Lock's own count in the charts and the dashboard widget is now called "Bypassed Cloudflare®*" (it was "Blocked by Origin Lock" or "Origin Lock would have blocked"). A footnote explains it: direct requests to this web server, bypassing the Cloudflare® firewall, and whether Origin Lock blocked them. People who manage Origin Lock get a link to those requests in Origin Lock > Logs. With the .htaccess layer, it says that requests the web server refuses never reach WordPress, so they are not counted.
* **Changed:** every blocked request is now counted, so the charts stay exact during an attack (before, they counted log entries, which stopped at 30 a minute) and even when logging of blocked requests is off. The log combines the same request repeated within a minute into one entry ("100 times that minute") and allows up to 120 new entries a minute. This costs fewer database queries per blocked request than before. Existing log entries are counted when updating, so the charts keep their history.
* **Changed:** the token instructions match the current Cloudflare® token form. Permissions are named by the form's sections and rows, such as "Analytics & Logs > Analytics > Read", "Rules & Configuration > Transform Rules > Edit" and "App Security > Zone Security Center Insights > Read", and the domain is chosen under "Policies" (it was "Zone Resources"). Settings > Key and Cloudflare® shows each permission with the section it is under.

= 0.8.5 =
* **Fix:** the warning "Another rule in .htaccess may cancel the IP restriction" no longer appears when the IP check runs in WordPress (both checks on LiteSpeed with "Use Client IP in Header"). There, .htaccess checks only the secret header, which that rule cannot cancel. A warning already showing clears by itself within an hour.
* Fix: the option explanations no longer say the Cloudflare® IP check cannot work with LiteSpeed's "Use Client IP in Header": since 0.8.4 it works there, done in WordPress.

= 0.8.4 =
* **New:** on servers that put the visitor's address in place of the Cloudflare® address (such as LiteSpeed's "Use Client IP in Header"), the Cloudflare® IP check works again where the server still provides the original address to WordPress (PROXY_REMOTE_ADDR), so you can use both checks. Run the checks again on the Origin Lock dashboard ("Check now") to turn this on. With the .htaccess layer, .htaccess checks the secret header and WordPress checks both.
* Security: on those servers, requests from the server itself and from your server addresses are now recognised by the connection's real address, not by the visitor address the server substituted, which a visitor-IP header could fake when the server trusts it from anyone.
* **New:** the WordPress dashboard widget shows a column chart of blocked requests over the last 14 days: what Cloudflare® blocked and what Origin Lock blocked itself. Hover over a day for its numbers. Cloudflare® numbers fill in over the days after updating, because the plugin reads a week at a time.
* **Changed:** once Origin Lock is set up, the Setup Wizard leaves the menu. Run it again with "Run the Setup Wizard Again" at the top of Origin Lock > Settings.
* Changed: Cloudflare® and its product names carry their trademark marks (Cloudflare®, Ray ID™, API Shield®, Cloudflare Tunnel™).
* Fix: on Cloudflare® activity, the "Refresh now" button and the Security Events link line up.

= 0.8.3 =
* **Changed:** on Cloudflare® activity, the same request blocked the same way several times within a few minutes now shows once under "Latest", with how many times (for example "3 times in 2 minutes"). Scanners often send an attack two or three times in a row. The pop-up's arrows still step through each Ray ID™.

= 0.8.2 =
* **Changed:** on Cloudflare® activity, looking up a Ray ID™ opens the answer in a pop-up instead of reloading the page. Choose a Ray ID™ under "Latest" and use the arrows, or the left and right arrow keys, to step through the other blocks without closing it.
* New: "Open this event in Cloudflare®" opens the request itself in the Cloudflare® Security Events, filtered by its Ray ID™, instead of the general Security Events page. Sites connected before this version look up their Cloudflare® account once to build the link.
* Fix: "Blocked by One of your custom security rules" now reads "Blocked by one of your custom security rules".

= 0.8.1 =
* **New:** Token permissions (Settings > Key and Cloudflare®) lists every permission the API token can have, what each is for, whether it works, and the steps to add a missing one. "Check permissions" checks them again. Every message about a missing permission now links there instead of giving its own steps.
* **Changed:** the number on the Origin Lock menu now counts only the messages at the top of the Origin Lock dashboard. Security checks that need a look no longer add to it.
* Changed: findings from Cloudflare® Security Insights are described in plain words, including old TLS versions, DNS records that bypass Cloudflare®, email records, two-factor login and the certificate key type (ECDSA P-256). Each links to the Cloudflare® page where it is fixed and to the recommendation from Cloudflare®.
* Changed: hiding or showing a security check no longer reloads the page.
* Fix: findings the plugin did not know linked to a Cloudflare® page that did not list them. They now open Security Insights, where Cloudflare® lists them.
* Fix: the Cloudflare® "old TLS versions" finding no longer repeats the plugin's own "Oldest TLS version allowed" check.

= 0.8.0 =
* **New:** Cloudflare® activity (Origin Lock > Cloudflare® activity): what Cloudflare® blocked or challenged on your site in the last 24 hours and 7 days, sorted into kinds (logins, admin and uploads; probes for private files; known attacks; everything else), with the top addresses, rules and countries and the latest blocks. Read-only, and visitors' IP addresses are never read or stored.
* **New:** "Why was this blocked?": paste the Ray ID™ from the Cloudflare® block page to see which Cloudflare® feature or rule blocked the request, which part of the site it hit, and what to do if it was a mistake.
* **New:** Cloudflare® security checks on the Origin Lock dashboard, read every day: Always Use HTTPS, the oldest TLS version allowed, HSTS, whether a custom security rule protects the WordPress login page, blocks on the WordPress admin or media uploads, and the findings from Cloudflare® Security Insights (such as missing SPF or DMARC email records), each in plain words with a link to the right Cloudflare® page. Checks show "Needs a look", "Optional", "OK" or "Not checked". Hide a check that does not apply to your site.
* **Changed:** Cloudflare® activity and the security checks need three more read-only permissions on the API token. Blocking works without them. Token permissions (Settings > Key and Cloudflare®) shows which ones are missing and how to add them.
* New: the dashboard widget shows how many requests Cloudflare® blocked in the last 24 hours.
* New: AI assistants can read Cloudflare® activity, look up Ray ID™ values and read the security checks with the get-cloudflare-activity, lookup-ray-id and get-security-checks abilities. run-checks also re-reads the security checks.

= 0.7.0 =
* **New:** the secret header and the Cloudflare® IP addresses can be used together, and that is now the recommended choice: a request must come from Cloudflare® and carry the key. Method is now two checkboxes in the wizard and Settings. Existing sites keep their current method, and their .htaccess rules are unchanged.
* New: ".htaccess debug mode" (Settings > .htaccess). While on, emails about restored .htaccess rules attach a copy of the file as it was before the fix, with Origin Lock's keys removed, and start with a warning to turn the mode off (in both the HTML and plain-text versions of the email). It turns itself off after 7 days. Also available to AI assistants as the set-htaccess-debug ability.
* New: choose how often the automatic key changes, from every hour to every 90 days (hours, days or weeks). Every day stays the default and the recommendation. Also reported by the get-status ability.
* New: the Origin Lock menu shows a count when messages are waiting on its dashboard.
* New: a changelog on the Origin Lock dashboard, with the changes most likely to affect you highlighted. After an update, a dashboard message lists what changed in the new version.
* Changed: new menu icon (a cloud with a padlock).
* Changed: copyright notices (Pixelated, https://pixelated.com.au, ABN 63 404 386 031) in the plugin's files and at the foot of its pages.
* Changed: the product name is written Cloudflare® where it appears, with a trademark notice in the readme.
* **Fixed:** about an hour after each key rotation, Origin Lock reported its own .htaccess rules as "edited by someone or something other than the plugin", restored them and sent an alert email. The old key's grace period ending now updates the rules straight away.
* Fixed: an .htaccess file saved with Windows line endings was reported as edited and restored.
* Fixed: the icon on "Validate your changes" (and other buttons with icons) could disappear when another plugin or the theme coloured WordPress icons. Button icons now always use the button's text colour.

= 0.6.0 =
* **Changed:** "Keep Origin Lock running" and its must-use loader are removed (the loader is deleted automatically). Origin Lock stays an ordinary plugin, so it updates as usual.
* **New:** when you choose who can manage Origin Lock, other administrators still see it on the Plugins screen, with "Managed by" and those people or roles in place of its links. They cannot deactivate, update, replace (by uploading a zip) or edit it, or change its automatic updates. Login usernames are never shown.
* New: "Automatic updates" on Settings > Access, recommended when access is limited, so new versions still arrive when none of the people who manage it are around. Also available to AI assistants as the set-auto-updates ability; get-status reports auto_updates and managed_by.

= 0.5.0 =
* **New:** "Keep Origin Lock running" (Settings > Access), an optional must-use loader that starts the plugin even if it is switched off without its own deactivation step. Recommended when access is restricted. Managers deactivating the plugin removes the loader; it is put back on activation, repaired if missing, and removed on uninstall. A notice explains when the plugin is only running because of the loader.
* New: boxes that ask you to change something (the token permission notice, "not behind Cloudflare®" and "checks could not be completed") have a "Validate your changes" button that runs the checks again.
* "Check now" and "Validate your changes" have icons.
* The "Full (strict)" steps link only to the Cloudflare® encryption mode page ("Configure").

= 0.4.0 =
* New: WordPress Abilities API support (WordPress 6.9+), so AI assistants connected through MCP and REST API clients can get the status, run the checks, read the log, pause or resume blocking, and rotate the key. Only people allowed to manage the plugin can use them. Turn them off with the pxol_abilities_enabled filter.
* Token instructions: adding the Zone Settings Read permission now uses the Cloudflare® "Search for permission groups..." field.
* The steps for switching to "Full (strict)" link straight to the SSL/TLS pages in Cloudflare®.

= 0.3.1 =
* The "Connection from Cloudflare® to this server" box is now a card on the dashboard, with its details always shown.
* When the API token cannot read the SSL/TLS mode, the card shows a notice with the steps to update the token's permissions. Close it until the next check, or press Ignore to hide it.
* The dashboard uses the full width of the screen and adds a column when there is room.
* Fixed the dashboard scrolling sideways on phones.

= 0.3.0 =
* New: reads the Cloudflare® SSL/TLS encryption mode (needs the optional Zone > Zone Settings > Read token permission, now included in the "Create the token" link). The dashboard notice states the real mode: "Full (strict)" shows as encrypted and verified; "Full", "Flexible" and "Off" explain the risk and, when the server's certificate already supports it, how to switch to "Full (strict)".
* The connection check has a fifth, optional step for the SSL/TLS mode; a missing permission shows as a warning, not a failure.
* The mode is checked on connecting, on "Check now", on "Run the check again" and daily, and appears in the dashboard widget for managers.
* **Existing tokens keep working. To see the mode, add Zone > Zone Settings > Read to the token in Cloudflare®.**

= 0.2.5 =
* "Confirm it from outside": removed the "Not confirmed" notice. The card still says where the address came from, and its guide to the 000 result covers a wrong address.

= 0.2.4 =
* "Confirm it from outside": the curl command now includes -k. Servers with a Cloudflare® Origin Certificate (trusted only by Cloudflare®) made curl stop at the certificate and print 000 instead of the status code. It also stops after 10 seconds.
* The card explains each result: 403 (blocked, as wanted), 000 (no answer: a firewall or the wrong address, and how to tell which) and 200/301/302 (not blocked).
* An address only known as the server's outgoing address is marked "Not confirmed", with advice to ask the host for the incoming one.

= 0.2.3 =
* Code boxes: the Copy button is now light on the dark background, for readable contrast.

= 0.2.2 =
* "Confirm it from outside": the test command now has your server's public IP address filled in, picked from the addresses found during the checks (the address answering with your site's certificate first). It falls back to ORIGIN_IP only if no public address was found.
* Code boxes: the Copy button no longer overflows one-line boxes.

= 0.2.1 =
* Origin certificate check: tries the server's own public addresses before 127.0.0.1 and keeps the certificate that names the site. If the server only answers with a certificate for another name (usually its default certificate), the notice now says the check could not be done instead of reporting a fault.
* "Not from a trusted authority" now only checks who issued the certificate; whether it names the site is checked separately.
* Advice about "Full (strict)" mode no longer says visitors will see an error page when that is not known.
* The certificate notice has Technical details listing each address tried and what it answered with.

= 0.2.0 =
* Setup wizard: connecting Cloudflare® now happens on one page. The token is checked without leaving the page, the result shows above the button, and the key and header rule are created (or the key replaced) in the same step. Continue unlocks once it works.
* Setup wizard: new "Who can manage" step.
* Removed the Zone ID field: with the pre-filled token permissions the domain is always found automatically.
* **Removed:** the option to turn on blocking without verifying the path through Cloudflare®.
* **New:** WordPress dashboard widget: full status for people who manage the plugin; a simple protected / not protected for other users, and the managers are emailed when there is a fault.
* Checks the certificate this server presents to Cloudflare® (Cloudflare® Origin Certificate, public, self-signed or missing) and shows its status and advice on the dashboard.
* Settings are split into tabs.
* Removed the "Options Explained" page (each option is explained where it is chosen).
* The "server rewrites visitor IPs" notice is replaced by a "?" explanation in the checks table.

= 0.1.2 =
* Fix: the "Create the token in Cloudflare®" link now pre-fills Zone > Transform Rules > Edit. It filled in the account-level permission before, which cannot edit the domain's rules.

= 0.1.1 =
* Setup wizard: big choices start unselected (unless only one is available) and must be chosen to continue; choices are kept when going Back; key management has its own step with no separate Save button.
* Instructions and error messages link straight to the right Cloudflare® dashboard page.
* Cloudflare® errors show what Cloudflare® actually said (request, HTTP status and message) under "Technical details".
* Connection check tells network, token, domain and Transform Rules permission problems apart, step by step.
* A token that cannot see any domains, or not this one, gets its own explanation listing the domains it can see.
* Zone ID can be entered by hand when the domain is not found automatically.
* "Create the token in Cloudflare®" button opens the token form with the permissions filled in.
* Settings: the token, Zone ID and connection check now sit inside the Automatic key option; the other option has a switch button.

= 0.1.0 =
* First release.
* Generated .htaccess rules carry a "do not edit" warning.
* Email alerts when the .htaccess rules have to be restored.
* Header rule covers www and non-www hostnames by default.
* Deactivation explains what to do if the rules cannot be removed.
* Pause blocking for a set time instead of deactivating; choose whether deactivation keeps the .htaccess rules.
* Deleting the plugin lists anything you must remove by hand (Cloudflare® rule or API token, wp-config.php lines) before it goes ahead.
* .htaccess rules record when they were last updated.
