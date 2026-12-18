<?php
/**
 * Explains Cloudflare security events in plain words for a WordPress site.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock\Cloudflare;

/**
 * Pure functions, no I/O: which Cloudflare feature acted, what the action
 * means, which part of a WordPress site a path belongs to, and which kind
 * of block an event is.
 */
final class BlockExplainer {

	public const KIND_SITE    = 'site';
	public const KIND_PROBES  = 'probes';
	public const KIND_ATTACKS = 'attacks';
	public const KIND_OTHER   = 'other';

	/**
	 * Paths of files no WordPress site serves to the public: configuration,
	 * backups, version control, other software. Requests for them are scanners.
	 */
	private const PROBES = array(
		'#/wp-config\.php#i',
		'#/\.(env|git|svn|hg|aws|ssh|docker|vscode|idea|ds_store|htpasswd|htaccess)\b#i',
		'#\.(bak|old|orig|save|swp|sql|tar|tgz|gz|zip|rar|7z)(~|$)#i',
		'#~$#',
		'#/(phpmyadmin|pma|adminer|cgi-bin|vendor/phpunit|actuator|boaform|owa|hnap1|solr|_ignition|telescope)\b#i',
		'#\.(aspx?|jsp|cfm)$#i',
		'#/(backup|dump|database|db)\.(json|ya?ml|ini|xml|php)$#i',
	);

	/**
	 * Words in a rule name that mean a known attack pattern.
	 */
	private const ATTACK_RULE = '/\b(cve|rce|remote code|code execution|injection|sqli|xss|cross.site|traversal|file inclusion|lfi|rfi|log4j|deserial|shellshock|webshell|exploit)/i';

	/**
	 * Name of the Cloudflare feature that acted, from the event's "source".
	 *
	 * @param string $source Source, e.g. firewallManaged.
	 */
	public static function source_name( string $source ): string {
		$names = array(
			'firewallmanaged'             => __( 'Cloudflare® Managed Rules (Web Application Firewall)', 'pixelated-origin-lock' ),
			'waf'                         => __( 'Web Application Firewall', 'pixelated-origin-lock' ),
			'firewallcustom'              => __( 'One of your custom security rules', 'pixelated-origin-lock' ),
			'firewallrules'               => __( 'One of your firewall rules', 'pixelated-origin-lock' ),
			'ratelimit'                   => __( 'A rate limiting rule', 'pixelated-origin-lock' ),
			'bic'                         => __( 'Browser Integrity Check', 'pixelated-origin-lock' ),
			'securitylevel'               => __( 'Security Level (the visitor\'s IP reputation)', 'pixelated-origin-lock' ),
			'botfight'                    => __( 'Bot Fight Mode', 'pixelated-origin-lock' ),
			'botmanagement'               => __( 'Bot Management', 'pixelated-origin-lock' ),
			'l7ddos'                      => __( 'DDoS protection', 'pixelated-origin-lock' ),
			'asn'                         => __( 'An IP Access rule for a network', 'pixelated-origin-lock' ),
			'country'                     => __( 'An IP Access rule for a country', 'pixelated-origin-lock' ),
			'ip'                          => __( 'An IP Access rule for an IP address', 'pixelated-origin-lock' ),
			'iprange'                     => __( 'An IP Access rule for an IP range', 'pixelated-origin-lock' ),
			'uablock'                     => __( 'A User Agent Blocking rule', 'pixelated-origin-lock' ),
			'zonelockdown'                => __( 'A Zone Lockdown rule', 'pixelated-origin-lock' ),
			'hot'                         => __( 'Hotlink Protection', 'pixelated-origin-lock' ),
			'validation'                  => __( 'Request validation (a malformed request)', 'pixelated-origin-lock' ),
			'apishield'                   => __( 'API Shield®', 'pixelated-origin-lock' ),
			'apishieldschemavalidation'   => __( 'API Shield® schema validation', 'pixelated-origin-lock' ),
			'apishieldtokenvalidation'    => __( 'API Shield® token validation', 'pixelated-origin-lock' ),
			'apishieldsequencemitigation' => __( 'API Shield® sequence rules', 'pixelated-origin-lock' ),
			'dlp'                         => __( 'Data Loss Prevention', 'pixelated-origin-lock' ),
		);
		/* translators: %s: Cloudflare's internal name for a security feature */
		return $names[ strtolower( $source ) ] ?? sprintf( __( 'Cloudflare® security feature "%s"', 'pixelated-origin-lock' ), $source );
	}

	/**
	 * What to do if a block by this feature was a mistake.
	 *
	 * @param string $source Source.
	 */
	public static function source_fix( string $source ): string {
		$rules = __( 'In Cloudflare®, open Security, then Security rules.', 'pixelated-origin-lock' );
		switch ( strtolower( $source ) ) {
			case 'firewallmanaged':
			case 'waf':
				return __( 'If this was a real person or a service you use, add a custom rule that skips the managed rules for this path only, as narrowly as you can.', 'pixelated-origin-lock' ) . ' ' . $rules;
			case 'firewallcustom':
			case 'firewallrules':
				return __( 'A rule someone on your Cloudflare® account created did this. Check whether it is broader than intended.', 'pixelated-origin-lock' ) . ' ' . $rules;
			case 'ratelimit':
				return __( 'Too many requests came from one visitor in a short time. If a real person or tool needs more, raise the limit or leave this path out of the rule.', 'pixelated-origin-lock' ) . ' ' . $rules;
			case 'bic':
				return __( 'The request was missing normal browser headers, which is typical of scripts. If a service you rely on (an uptime monitor, a payment webhook) was blocked, turn the check off for its path with a Configuration Rule.', 'pixelated-origin-lock' );
			case 'securitylevel':
				return __( 'The visitor\'s IP address has a poor reputation. If real visitors are affected, lower the Security Level in the Cloudflare® security settings.', 'pixelated-origin-lock' );
			case 'botfight':
				return __( 'Bot Fight Mode cannot be skipped for single paths. If it blocks a service you need, turn it off in the Cloudflare® security settings.', 'pixelated-origin-lock' );
			case 'botmanagement':
				return __( 'Cloudflare® scored this request as a bot. Check your bot settings if a service you need is affected.', 'pixelated-origin-lock' );
			case 'l7ddos':
				return __( 'Cloudflare® treated the request as part of an attack. Usually there is nothing to do; if real visitors were affected, contact Cloudflare® support.', 'pixelated-origin-lock' );
			case 'asn':
			case 'country':
			case 'ip':
			case 'iprange':
				return __( 'An IP Access rule on your account matched this visitor. Check the IP Access rules.', 'pixelated-origin-lock' ) . ' ' . $rules;
			case 'hot':
			case 'validation':
				return __( 'Usually there is nothing to do.', 'pixelated-origin-lock' );
			default:
				return __( 'Open the event in the Cloudflare® Security Events for the details.', 'pixelated-origin-lock' );
		}
	}

	/**
	 * What happened to the request, in words.
	 *
	 * @param string $action Action, e.g. block or managed_challenge.
	 */
	public static function action_text( string $action ): string {
		$action = strtolower( $action );
		if ( 'block' === $action ) {
			return __( 'Blocked', 'pixelated-origin-lock' );
		}
		if ( str_contains( $action, 'solved' ) || str_contains( $action, 'bypass' ) ) {
			return __( 'Challenge passed', 'pixelated-origin-lock' );
		}
		if ( str_contains( $action, 'challenge' ) ) {
			return __( 'Shown a challenge', 'pixelated-origin-lock' );
		}
		if ( 'log' === $action ) {
			return __( 'Logged only (not blocked)', 'pixelated-origin-lock' );
		}
		if ( in_array( $action, array( 'skip', 'allow' ), true ) ) {
			return __( 'Allowed by a rule', 'pixelated-origin-lock' );
		}
		if ( str_contains( $action, 'connection' ) ) {
			return __( 'Connection closed', 'pixelated-origin-lock' );
		}
		return $action;
	}

	/**
	 * Which part of a WordPress site a path belongs to.
	 *
	 * @param string $path Request path.
	 * @return string login, admin, uploads, api, cron or page.
	 */
	public static function part( string $path ): string {
		$path = strtolower( $path );
		if ( str_contains( $path, '/wp-login.php' ) ) {
			return 'login';
		}
		if ( str_contains( $path, '/wp-admin/async-upload.php' ) || str_contains( $path, '/wp-json/wp/v2/media' ) ) {
			return 'uploads';
		}
		if ( str_contains( $path, '/wp-admin/admin-ajax.php' ) || str_contains( $path, '/wp-json/' ) || str_contains( $path, '/xmlrpc.php' ) ) {
			return 'api';
		}
		if ( str_contains( $path, '/wp-admin' ) ) {
			return 'admin';
		}
		if ( str_contains( $path, '/wp-cron.php' ) ) {
			return 'cron';
		}
		return 'page';
	}

	/**
	 * Name of a site part.
	 *
	 * @param string $part Part from part().
	 */
	public static function part_label( string $part ): string {
		$labels = array(
			'login'   => __( 'Login page', 'pixelated-origin-lock' ),
			'uploads' => __( 'Media uploads', 'pixelated-origin-lock' ),
			'api'     => __( 'WordPress API (REST, AJAX, XML-RPC)', 'pixelated-origin-lock' ),
			'admin'   => __( 'WordPress admin', 'pixelated-origin-lock' ),
			'cron'    => __( 'Scheduled tasks (WP-Cron)', 'pixelated-origin-lock' ),
			'page'    => __( 'Public page or file', 'pixelated-origin-lock' ),
		);
		return $labels[ $part ] ?? $part;
	}

	/**
	 * Whether a path is a file no WordPress site should serve.
	 *
	 * @param string $path Request path.
	 */
	public static function is_probe( string $path ): bool {
		foreach ( self::PROBES as $pattern ) {
			if ( preg_match( $pattern, $path ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Which kind of block an event is. Probes come first (nobody legitimate
	 * asks for wp-config.php), then the site's own working parts, so blocks
	 * that may have stopped real people are never hidden under "attacks".
	 *
	 * @param string $path Request path.
	 * @param string $rule Rule name.
	 */
	public static function kind( string $path, string $rule ): string {
		if ( self::is_probe( $path ) ) {
			return self::KIND_PROBES;
		}
		if ( 'page' !== self::part( $path ) ) {
			return self::KIND_SITE;
		}
		if ( preg_match( self::ATTACK_RULE, $rule ) ) {
			return self::KIND_ATTACKS;
		}
		return self::KIND_OTHER;
	}

	/**
	 * Label and meaning of each kind, in display order.
	 *
	 * @return array<string, array{label: string, meaning: string}>
	 */
	public static function kinds(): array {
		return array(
			self::KIND_SITE    => array(
				'label'   => __( 'Logins, admin, uploads and the WordPress API', 'pixelated-origin-lock' ),
				'meaning' => __( 'Could be you, your editors or a service you use, but also password guessing. If someone saw a Cloudflare® block page, look up their Ray ID™.', 'pixelated-origin-lock' ),
			),
			self::KIND_PROBES  => array(
				'label'   => __( 'Probes for private files', 'pixelated-origin-lock' ),
				'meaning' => __( 'Scanners looking for configuration files, backups and other software. Blocked as intended; nothing to do.', 'pixelated-origin-lock' ),
			),
			self::KIND_ATTACKS => array(
				'label'   => __( 'Known attack patterns', 'pixelated-origin-lock' ),
				'meaning' => __( 'Requests that match known exploits, such as code injection. Blocked as intended.', 'pixelated-origin-lock' ),
			),
			self::KIND_OTHER   => array(
				'label'   => __( 'Other requests to your pages', 'pixelated-origin-lock' ),
				'meaning' => __( 'Worth a look if visitors tell you they cannot reach the site.', 'pixelated-origin-lock' ),
			),
		);
	}

	/**
	 * The Ray ID in what someone pasted ("Ray ID: 8f2a1b3c4d5e6f70-SYD"),
	 * lower case without the location, or null.
	 *
	 * @param string $input Pasted text.
	 */
	public static function parse_ray( string $input ): ?string {
		return preg_match( '/(?<![0-9a-f])([0-9a-f]{16})(?:-[a-z]{3})?(?![0-9a-z])/', strtolower( $input ), $m ) ? $m[1] : null;
	}
}
