<?php
/**
 * Short names for user agents.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock\Cloudflare;

defined( 'ABSPATH' ) || exit;

/**
 * Turns what a visitor's program calls itself into a few words, such as
 * "Chrome 131 on Windows", "curl" or "Googlebot", to show and to filter on.
 * Anyone can send any name, so this says what was claimed, not what is true.
 */
final class UserAgent {

	/**
	 * Browsers by the part of a user agent that gives their version. Most
	 * also claim to be Chrome or Safari, so those come last.
	 */
	private const BROWSERS = array(
		'Headless Chrome'   => '#HeadlessChrome/(\d+)#',
		'Edge'              => '#Edg(?:e|A|iOS)?/(\d+)#',
		'Opera'             => '#(?:OPR|OPT)/(\d+)#',
		'Samsung Internet'  => '#SamsungBrowser/(\d+)#',
		'Firefox'           => '#(?:Firefox|FxiOS)/(\d+)#',
		'Chrome'            => '#(?:Chrome|CriOS)/(\d+)#',
		'Safari'            => '#Version/(\d+)[\d.]* .*Safari/#',
		'Internet Explorer' => '#(?:MSIE |Trident/.*rv:)(\d+)#',
	);

	/**
	 * Systems by the part of a user agent that names them.
	 */
	private const SYSTEMS = array(
		'iPhone'   => 'iOS',
		'iPad'     => 'iPadOS',
		'Android'  => 'Android',
		'Windows'  => 'Windows',
		'Mac OS X' => 'macOS',
		'CrOS'     => 'ChromeOS',
		'Linux'    => 'Linux',
	);

	/**
	 * A user agent in a few words, or '' for none.
	 *
	 * @param string $agent User agent.
	 */
	public static function label( string $agent ): string {
		$agent = trim( $agent );
		if ( '' === $agent ) {
			return '';
		}
		if ( ! str_starts_with( $agent, 'Mozilla/' ) ) {
			return self::short( (string) preg_replace( '#[/(;].*$#s', '', $agent ), $agent );
		}
		if ( preg_match( '#([\w.-]*(?:bot|crawler|spider|scanner|slurp|externalhit)[\w.-]*)#i', $agent, $m ) ) {
			return self::short( $m[1], $agent );
		}
		foreach ( self::BROWSERS as $name => $pattern ) {
			if ( ! preg_match( $pattern, $agent, $m ) ) {
				continue;
			}
			$name = $name . ' ' . $m[1];
			foreach ( self::SYSTEMS as $needle => $system ) {
				if ( str_contains( $agent, $needle ) ) {
					/* translators: 1: browser and version, 2: operating system, e.g. "Chrome 131 on Windows" */
					return sprintf( __( '%1$s on %2$s', 'pixelated-origin-lock' ), $name, $system );
				}
			}
			return $name;
		}
		return self::short( $agent, $agent );
	}

	/**
	 * A name of limited length, or the user agent when nothing is left of it.
	 *
	 * @param string $name  Name.
	 * @param string $agent User agent.
	 */
	private static function short( string $name, string $agent ): string {
		$name = trim( $name );
		$name = '' !== $name ? $name : $agent;
		return mb_strlen( $name ) > 40 ? mb_substr( $name, 0, 39 ) . '…' : $name;
	}
}
