<?php
/**
 * Plain-language explanations and recommendations.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock\Admin;

use Pixelated\OriginLock\Cloudflare\Detector;
use Pixelated\OriginLock\Htaccess;
use Pixelated\OriginLock\Server\Environment;
use Pixelated\OriginLock\Settings;

/**
 * What each option does, why you might pick it, its pros and cons, and which
 * one this server should use.
 */
final class Guide {

	/**
	 * Explanations for every option.
	 *
	 * @return array<string, array{title: string, what: string, why: string, pros: string[], cons: string[]}>
	 */
	public static function options(): array {
		return array(
			'method_key'     => array(
				'title' => __( 'Secret header (key)', 'pixelated-origin-lock' ),
				'what'  => __( 'Cloudflare® adds a secret header to every request it forwards to your server. Your server only answers requests that carry the right key, and blocks everything else with a 403 error.', 'pixelated-origin-lock' ),
				'why'   => __( 'Only your own Cloudflare® account knows the key, so only traffic that went through your Cloudflare® setup (with its firewall, bot protection and caching) can reach your server.', 'pixelated-origin-lock' ),
				'pros'  => array(
					__( 'Strong: other Cloudflare® customers cannot get through, even though they use the same Cloudflare® network.', 'pixelated-origin-lock' ),
					__( 'Works on every host, including LiteSpeed with "Use Client IP in Header" and servers behind load balancers.', 'pixelated-origin-lock' ),
					__( 'Nothing to update when Cloudflare® adds new IP addresses.', 'pixelated-origin-lock' ),
					__( 'Can be changed automatically through the Cloudflare® API, every day by default.', 'pixelated-origin-lock' ),
				),
				'cons'  => array(
					__( 'Needs one header rule in Cloudflare® (the plugin can create it for you).', 'pixelated-origin-lock' ),
					__( 'If someone deletes or turns off that rule in Cloudflare®, visitors are blocked until it is fixed.', 'pixelated-origin-lock' ),
				),
			),
			'method_ip'      => array(
				'title' => __( 'Cloudflare® IP addresses', 'pixelated-origin-lock' ),
				'what'  => __( 'Your server only answers requests whose connection comes from one of the Cloudflare® published IP address ranges.', 'pixelated-origin-lock' ),
				'why'   => __( 'Requests from anywhere else, such as bots scanning your server\'s IP address directly, are blocked before they can reach WordPress.', 'pixelated-origin-lock' ),
				'pros'  => array(
					__( 'No setup in Cloudflare®.', 'pixelated-origin-lock' ),
					__( 'No key to keep safe or change.', 'pixelated-origin-lock' ),
				),
				'cons'  => array(
					__( 'Weaker: anyone can sign up to Cloudflare®, point their own domain at your server\'s IP address and get through, bypassing your firewall rules.', 'pixelated-origin-lock' ),
					__( 'Does not work if your server replaces the Cloudflare® address with the visitor\'s without keeping the original (for example mod_remoteip), or sits behind a load balancer.', 'pixelated-origin-lock' ),
					__( 'With LiteSpeed "Use Client IP in Header", the check runs in WordPress only, so the blocking location has to be WordPress (PHP).', 'pixelated-origin-lock' ),
					__( 'Cloudflare® occasionally changes its IP list; the plugin refreshes it weekly, but a stale list can block traffic from new Cloudflare® addresses.', 'pixelated-origin-lock' ),
				),
			),
			'method_both'    => array(
				'title' => __( 'Secret header and Cloudflare® IP addresses', 'pixelated-origin-lock' ),
				'what'  => __( 'Your server only answers requests that come from the Cloudflare® IP address ranges and also carry the secret header.', 'pixelated-origin-lock' ),
				'why'   => __( 'Each check covers the other\'s weak spot: the header stops other Cloudflare® customers, and the IP check means a leaked key is useless from anywhere outside Cloudflare®.', 'pixelated-origin-lock' ),
				'pros'  => array(
					__( 'Strongest option: a request needs both the right network and the right key.', 'pixelated-origin-lock' ),
					__( 'If the key ever leaks (for example in a log or backup), it cannot be used to reach the server directly.', 'pixelated-origin-lock' ),
				),
				'cons'  => array(
					__( 'Has the setup of both: a header rule in Cloudflare®, and an up-to-date list of the Cloudflare® IP addresses.', 'pixelated-origin-lock' ),
					__( 'Not available where the server replaces the Cloudflare® address with the visitor\'s without keeping the original (for example mod_remoteip), or sits behind a load balancer.', 'pixelated-origin-lock' ),
					__( 'With LiteSpeed "Use Client IP in Header", .htaccess checks the secret header and WordPress checks the IP address as well.', 'pixelated-origin-lock' ),
				),
			),
			'layer_htaccess' => array(
				'title' => __( '.htaccess (web server)', 'pixelated-origin-lock' ),
				'what'  => __( 'The plugin writes rules at the top of your .htaccess file. Apache or LiteSpeed checks every request against them before WordPress starts.', 'pixelated-origin-lock' ),
				'why'   => __( 'Blocked requests cost almost nothing, and every file on the site is protected, not just WordPress pages.', 'pixelated-origin-lock' ),
				'pros'  => array(
					__( 'Protects everything: images, uploads, PHP files outside WordPress and old files you forgot about.', 'pixelated-origin-lock' ),
					__( 'Very fast and light; blocked requests never load PHP or the database, which matters during an attack.', 'pixelated-origin-lock' ),
					__( 'WordPress still checks requests as a backup, and warns you if the server ignores .htaccess.', 'pixelated-origin-lock' ),
				),
				'cons'  => array(
					__( 'Only Apache and LiteSpeed read .htaccess; Nginx does not.', 'pixelated-origin-lock' ),
					__( 'WordPress must be allowed to edit the file.', 'pixelated-origin-lock' ),
					__( 'If the Cloudflare® side breaks, WordPress cannot run to fix itself: you would need to remove the Origin Lock rules from .htaccess by FTP, or use the emergency switch in wp-config.php.', 'pixelated-origin-lock' ),
				),
			),
			'layer_php'      => array(
				'title' => __( 'WordPress (PHP)', 'pixelated-origin-lock' ),
				'what'  => __( 'The plugin checks each request as soon as WordPress loads and blocks it with a 403 error if it did not come through Cloudflare®.', 'pixelated-origin-lock' ),
				'why'   => __( 'Works on any server, needs no file changes, and is easy to turn off from the dashboard.', 'pixelated-origin-lock' ),
				'pros'  => array(
					__( 'Works on every web server, including Nginx.', 'pixelated-origin-lock' ),
					__( 'No files are changed.', 'pixelated-origin-lock' ),
					__( 'Easiest to recover from: deactivating the plugin turns it off.', 'pixelated-origin-lock' ),
				),
				'cons'  => array(
					__( 'Only protects requests that load WordPress; images, uploads and other files can still be fetched directly.', 'pixelated-origin-lock' ),
					__( 'Every blocked request still starts PHP and reads the database, which costs more during a flood.', 'pixelated-origin-lock' ),
				),
			),
			'source_api'     => array(
				'title' => __( 'Automatic key (Cloudflare® API)', 'pixelated-origin-lock' ),
				'what'  => __( 'You give the plugin a Cloudflare® API token limited to this domain. The plugin creates the header rule in Cloudflare® and changes the key regularly (every day by default).', 'pixelated-origin-lock' ),
				'why'   => __( 'A key that changes regularly soon becomes useless to anyone who sees it, and nothing has to be copied by hand.', 'pixelated-origin-lock' ),
				'pros'  => array(
					__( 'No copying and pasting; the rule is created for you.', 'pixelated-origin-lock' ),
					__( 'Changing the key every day limits the damage if the key ever leaks (for example in a server log or backup).', 'pixelated-origin-lock' ),
					__( 'Changing the key is safe: the new one is accepted before Cloudflare® starts sending it, and the old one keeps working for an hour.', 'pixelated-origin-lock' ),
				),
				'cons'  => array(
					__( 'The server needs to be able to reach api.cloudflare.com.', 'pixelated-origin-lock' ),
					__( 'The token is stored on your site (encrypted). Keep its permissions narrow: only this domain, only Transform Rules.', 'pixelated-origin-lock' ),
				),
			),
			'source_manual'  => array(
				'title' => __( 'Manual key', 'pixelated-origin-lock' ),
				'what'  => __( 'The plugin creates a key, and you paste it into a header rule in the Cloudflare® dashboard yourself.', 'pixelated-origin-lock' ),
				'why'   => __( 'No API access is needed, so it works even if your server cannot make outgoing connections.', 'pixelated-origin-lock' ),
				'pros'  => array(
					__( 'No API token stored on the site.', 'pixelated-origin-lock' ),
					__( 'Works without outgoing internet access.', 'pixelated-origin-lock' ),
				),
				'cons'  => array(
					__( 'The key only changes when you change it.', 'pixelated-origin-lock' ),
					__( 'A few minutes of setup in the Cloudflare® dashboard.', 'pixelated-origin-lock' ),
				),
			),
			'mode_monitor'   => array(
				'title' => __( 'Monitor mode', 'pixelated-origin-lock' ),
				'what'  => __( 'Nothing is blocked. Requests that would have been blocked are written to the log.', 'pixelated-origin-lock' ),
				'why'   => __( 'Lets you confirm real visitors, payment gateways and other services pass the check before you turn blocking on.', 'pixelated-origin-lock' ),
				'pros'  => array( __( 'Zero risk.', 'pixelated-origin-lock' ) ),
				'cons'  => array( __( 'Your server is not protected yet. Uses the WordPress check only, so static files are not logged.', 'pixelated-origin-lock' ) ),
			),
			'mode_enforce'   => array(
				'title' => __( 'Blocking', 'pixelated-origin-lock' ),
				'what'  => __( 'Requests that did not come through Cloudflare® get a 403 Forbidden error.', 'pixelated-origin-lock' ),
				'why'   => __( 'Attackers who find your server\'s real IP address can no longer bypass the Cloudflare® firewall and DDoS protection.', 'pixelated-origin-lock' ),
				'pros'  => array( __( 'Your origin server is hidden behind Cloudflare®.', 'pixelated-origin-lock' ) ),
				'cons'  => array( __( 'Services that call your server directly (some uptime monitors, webhooks that use the server\'s IP address) must go through your domain, or be allowed by IP address.', 'pixelated-origin-lock' ) ),
			),
		);
	}

	/**
	 * Recommended method, layer and key source for this server, with reasons.
	 *
	 * @return array{method: string, layer: string, key_source: string, ip_available: bool, htaccess_available: bool, reasons: array<string, string>}
	 */
	public static function recommend(): array {
		$detection = Detector::last();
		$server    = $detection['server'] ?? Environment::server();
		$htaccess  = Htaccess::status();
		$egress    = $detection['egress'] ?? null;
		$reasons   = array();

		$ip_available      = ! Detector::ip_method_blocked();
		$reasons['method'] = $ip_available
			? __( 'Using both is recommended: the secret header stops anyone else using Cloudflare®, and the IP check means the key alone is not enough to reach your server. Avoid IP addresses on their own, because anyone using Cloudflare® could get through.', 'pixelated-origin-lock' )
			: __( 'The secret header is the only option here, because your server replaces the Cloudflare® address with the visitor\'s, so IP checks would block everyone.', 'pixelated-origin-lock' );
		if ( Detector::ip_check_in_wordpress_only() ) {
			$reasons['method'] .= ' ' . __( 'Your server replaces the Cloudflare® address with the visitor\'s, but keeps the original for WordPress, so the IP check is done in WordPress.', 'pixelated-origin-lock' );
		}

		$htaccess_available = Environment::supports_htaccess( $server );
		if ( ! $htaccess_available ) {
			$layer            = Settings::LAYER_PHP;
			$reasons['layer'] = sprintf(
				/* translators: %s: web server name */
				__( 'WordPress is recommended because %s does not read .htaccess files.', 'pixelated-origin-lock' ),
				Environment::label( $server )
			);
		} elseif ( ! $htaccess['writable'] && false === $htaccess['owned_by_php'] ) {
			$layer            = Settings::LAYER_PHP;
			$reasons['layer'] = __( 'WordPress is recommended for now because .htaccess is owned by another system user, so the plugin cannot edit it. You can switch once the permissions are fixed.', 'pixelated-origin-lock' );
		} else {
			$layer            = Settings::LAYER_HTACCESS;
			$reasons['layer'] = sprintf(
				/* translators: %s: web server name */
				__( '.htaccess is recommended because %s reads it, and it protects every file on the site while blocking attacks more cheaply.', 'pixelated-origin-lock' ),
				Environment::label( $server )
			);
			if ( Environment::OPENLITE === $server ) {
				$reasons['layer'] .= ' ' . __( 'On OpenLiteSpeed, make sure "Auto Load from .htaccess" is on.', 'pixelated-origin-lock' );
			}
			if ( $ip_available && Detector::ip_check_in_wordpress_only() ) {
				$reasons['layer'] .= ' ' . __( 'With both checks, .htaccess checks the secret header for every file and WordPress also checks the IP address, because your server replaces the Cloudflare® address before .htaccess runs.', 'pixelated-origin-lock' );
			}
		}

		if ( false === $egress ) {
			$source                = Settings::KEY_SOURCE_MANUAL;
			$reasons['key_source'] = __( 'A manual key is recommended because your server cannot reach the Cloudflare® API.', 'pixelated-origin-lock' );
		} else {
			$source                = Settings::KEY_SOURCE_API;
			$reasons['key_source'] = __( 'The automatic key is recommended: it sets up Cloudflare® for you and changes the key regularly.', 'pixelated-origin-lock' );
		}

		return array(
			'method'             => $ip_available ? Settings::METHOD_BOTH : Settings::METHOD_KEY,
			'layer'              => $layer,
			'key_source'         => $source,
			'ip_available'       => $ip_available,
			'htaccess_available' => $htaccess_available,
			'reasons'            => $reasons,
		);
	}

	/**
	 * Further protection ideas shown on the help page.
	 *
	 * @return array<int, array{title: string, text: string}>
	 */
	public static function extras(): array {
		return array(
			array(
				'title' => __( 'Authenticated Origin Pulls (mTLS)', 'pixelated-origin-lock' ),
				'text'  => __( 'Cloudflare® can present a client certificate to your server on every connection, which the server verifies. It is the strongest way to prove a request came from your own domain in Cloudflare®, but needs web server configuration your host must do.', 'pixelated-origin-lock' ),
			),
			array(
				'title' => __( 'Cloudflare Tunnel™', 'pixelated-origin-lock' ),
				'text'  => __( 'A tunnel connects your server out to Cloudflare®, so the server needs no open web ports at all. Best when you control the server.', 'pixelated-origin-lock' ),
			),
			array(
				'title' => __( 'Server firewall', 'pixelated-origin-lock' ),
				'text'  => __( 'Your host can restrict ports 80 and 443 to the Cloudflare® IP ranges at the firewall, which stops unwanted traffic before the web server even sees it. Combine it with the secret header for the best result.', 'pixelated-origin-lock' ),
			),
			array(
				'title' => __( 'Change your server\'s IP address', 'pixelated-origin-lock' ),
				'text'  => __( 'If the server\'s IP address was public before you moved to Cloudflare®, it is probably still listed in DNS history sites. Locking the origin makes that harmless, but a new IP address adds further protection.', 'pixelated-origin-lock' ),
			),
		);
	}
}
