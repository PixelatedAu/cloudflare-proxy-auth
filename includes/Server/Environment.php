<?php
/**
 * Web server detection.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock\Server;

/**
 * Works out which web server runs the site and what it supports.
 */
final class Environment {

	public const APACHE    = 'apache';
	public const LITESPEED = 'litespeed';
	public const OPENLITE  = 'openlitespeed';
	public const NGINX     = 'nginx';
	public const IIS       = 'iis';
	public const UNKNOWN   = 'unknown';

	/**
	 * Detect the web server.
	 *
	 * @param array<string, mixed>|null $server $_SERVER (for tests).
	 */
	public static function server( ?array $server = null ): string {
		$server   = $server ?? $_SERVER;
		$software = strtolower( (string) ( $server['SERVER_SOFTWARE'] ?? '' ) );

		if ( isset( $server['LSWS_EDITION'] ) ) {
			return false !== stripos( (string) $server['LSWS_EDITION'], 'openlitespeed' ) ? self::OPENLITE : self::LITESPEED;
		}
		if ( false !== strpos( $software, 'openlitespeed' ) ) {
			return self::OPENLITE;
		}
		if ( false !== strpos( $software, 'litespeed' ) ) {
			return self::LITESPEED;
		}
		if ( false !== strpos( $software, 'apache' ) ) {
			return self::APACHE;
		}
		if ( false !== strpos( $software, 'nginx' ) || false !== strpos( $software, 'openresty' ) ) {
			return self::NGINX;
		}
		if ( false !== strpos( $software, 'microsoft-iis' ) ) {
			return self::IIS;
		}
		return self::UNKNOWN;
	}

	/**
	 * Human name for a server type.
	 *
	 * @param string $server Server type.
	 */
	public static function label( string $server ): string {
		$labels = array(
			self::APACHE    => 'Apache',
			self::LITESPEED => 'LiteSpeed',
			self::OPENLITE  => 'OpenLiteSpeed',
			self::NGINX     => 'Nginx',
			self::IIS       => 'Microsoft IIS',
			self::UNKNOWN   => __( 'an unrecognised web server', 'pixelated-origin-lock' ),
		);
		return $labels[ $server ] ?? $labels[ self::UNKNOWN ];
	}

	/**
	 * Whether the server reads .htaccess files.
	 *
	 * @param string $server Server type.
	 */
	public static function supports_htaccess( string $server ): bool {
		return in_array( $server, array( self::APACHE, self::LITESPEED, self::OPENLITE ), true );
	}

	/**
	 * Whether the server supports "Require ip" access rules in .htaccess.
	 * OpenLiteSpeed only reads rewrite rules from .htaccess.
	 *
	 * @param string $server Server type.
	 */
	public static function supports_htaccess_require( string $server ): bool {
		return in_array( $server, array( self::APACHE, self::LITESPEED ), true );
	}

	/**
	 * The system user PHP runs as, for permission explanations.
	 */
	public static function php_user(): string {
		if ( function_exists( 'posix_geteuid' ) && function_exists( 'posix_getpwuid' ) ) {
			$info = posix_getpwuid( posix_geteuid() );
			if ( is_array( $info ) && ! empty( $info['name'] ) ) {
				return (string) $info['name'];
			}
		}
		$user = get_current_user();
		return '' !== $user ? $user : __( 'unknown', 'pixelated-origin-lock' );
	}
}
