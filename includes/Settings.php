<?php
/**
 * Plugin settings storage.
 *
 * @package Pixelated\OriginLock
 */

namespace Pixelated\OriginLock;

use Pixelated\OriginLock\Support\IpUtils;
use Pixelated\OriginLock\Support\Store;

/**
 * Typed access to the plugin's settings, with defaults and sanitising.
 *
 * Every value lives in one autoloaded option, because the request guard
 * needs it on every request.
 */
final class Settings {

	public const OPTION = 'pxol_settings';

	public const MODE_OFF     = 'off';
	public const MODE_MONITOR = 'monitor';
	public const MODE_ENFORCE = 'enforce';

	public const METHOD_KEY  = 'key';
	public const METHOD_IP   = 'ip';
	public const METHOD_BOTH = 'both';

	public const LAYER_PHP      = 'php';
	public const LAYER_HTACCESS = 'htaccess';

	public const KEY_SOURCE_MANUAL = 'manual';
	public const KEY_SOURCE_API    = 'api';

	public const ON_DEACTIVATE_REMOVE = 'remove';
	public const ON_DEACTIVATE_KEEP   = 'keep';

	public const DEFAULT_HEADER = 'X-Origin-Auth';

	/**
	 * Default values.
	 *
	 * @return array<string, mixed>
	 */
	public static function defaults(): array {
		return array(
			'mode'                 => self::MODE_OFF,
			'method'               => self::METHOD_KEY,
			'layer'                => self::LAYER_PHP,
			'header_name'          => self::DEFAULT_HEADER,
			'key_source'           => self::KEY_SOURCE_MANUAL,
			'rotate_daily'         => true,
			'server_ips'           => array(),
			'cf_zone_id'           => '',
			'cf_zone_name'         => '',
			'cf_rule_hosts'        => array(),
			'ip_auto_refresh'      => true,
			'log_level'            => Logger::INFO,
			'log_retention_days'   => 30,
			'log_blocked'          => true,
			'email_alerts'         => true,
			'htaccess_debug_until' => 0,
			'on_deactivate'        => self::ON_DEACTIVATE_REMOVE,
			'paused_until'         => 0,
			'access_roles'         => array(),
			'access_users'         => array(),
			'wizard_completed'     => false,
		);
	}

	/**
	 * All settings, merged over defaults.
	 *
	 * @return array<string, mixed>
	 */
	public static function all(): array {
		$stored = Store::get( self::OPTION, array() );
		return array_merge( self::defaults(), is_array( $stored ) ? $stored : array() );
	}

	/**
	 * One setting.
	 *
	 * @param string $key Setting name.
	 * @return mixed
	 */
	public static function get( string $key ) {
		$all = self::all();
		return $all[ $key ] ?? null;
	}

	/**
	 * Update some settings. Values are sanitised; unknown keys are ignored.
	 *
	 * @param array<string, mixed> $changes New values.
	 * @return array<string, mixed> The saved settings.
	 */
	public static function update( array $changes ): array {
		$merged = array_merge( self::all(), $changes );
		$clean  = self::sanitize( $merged );
		Store::set( self::OPTION, $clean, true );
		return $clean;
	}

	/**
	 * Sanitise a full settings array.
	 *
	 * @param array<string, mixed> $input Raw values.
	 * @return array<string, mixed>
	 */
	public static function sanitize( array $input ): array {
		$defaults = self::defaults();
		$out      = array();

		$out['mode']       = self::choice( $input['mode'] ?? null, array( self::MODE_OFF, self::MODE_MONITOR, self::MODE_ENFORCE ), $defaults['mode'] );
		$method            = $input['method'] ?? null;
		$method            = is_array( $method ) ? self::method_from_parts( $method ) : $method;
		$out['method']     = self::choice( $method, array( self::METHOD_KEY, self::METHOD_IP, self::METHOD_BOTH ), $defaults['method'] );
		$out['layer']      = self::choice( $input['layer'] ?? null, array( self::LAYER_PHP, self::LAYER_HTACCESS ), $defaults['layer'] );
		$out['key_source'] = self::choice( $input['key_source'] ?? null, array( self::KEY_SOURCE_MANUAL, self::KEY_SOURCE_API ), $defaults['key_source'] );
		$out['log_level']  = self::choice( $input['log_level'] ?? null, Logger::levels(), $defaults['log_level'] );

		$header             = (string) ( $input['header_name'] ?? '' );
		$out['header_name'] = self::is_valid_header_name( $header ) ? $header : $defaults['header_name'];

		$out['rotate_daily']         = ! empty( $input['rotate_daily'] );
		$out['ip_auto_refresh']      = ! empty( $input['ip_auto_refresh'] );
		$out['log_blocked']          = ! empty( $input['log_blocked'] );
		$out['email_alerts']         = ! empty( $input['email_alerts'] );
		$out['on_deactivate']        = self::choice( $input['on_deactivate'] ?? null, array( self::ON_DEACTIVATE_REMOVE, self::ON_DEACTIVATE_KEEP ), $defaults['on_deactivate'] );
		$paused                      = (int) ( $input['paused_until'] ?? 0 );
		$out['paused_until']         = $paused > 0 || Pause::INDEFINITE === $paused ? $paused : 0;
		$out['wizard_completed']     = ! empty( $input['wizard_completed'] );
		$out['htaccess_debug_until'] = max( 0, (int) ( $input['htaccess_debug_until'] ?? 0 ) );

		$days                      = (int) ( $input['log_retention_days'] ?? $defaults['log_retention_days'] );
		$out['log_retention_days'] = max( 1, min( 3650, $days ) );

		$out['server_ips'] = self::sanitize_ips( (array) ( $input['server_ips'] ?? array() ) );

		$zone_id           = strtolower( (string) ( $input['cf_zone_id'] ?? '' ) );
		$out['cf_zone_id'] = preg_match( '/^[a-f0-9]{32}$/', $zone_id ) ? $zone_id : '';

		$out['cf_zone_name']  = self::sanitize_host( (string) ( $input['cf_zone_name'] ?? '' ) );
		$out['cf_rule_hosts'] = array_values(
			array_unique(
				array_filter( array_map( array( self::class, 'sanitize_host' ), (array) ( $input['cf_rule_hosts'] ?? array() ) ) )
			)
		);

		$out['access_roles'] = array_values( array_unique( array_filter( array_map( 'sanitize_key', (array) ( $input['access_roles'] ?? array() ) ) ) ) );
		$out['access_users'] = array_values( array_unique( array_filter( array_map( 'absint', (array) ( $input['access_users'] ?? array() ) ) ) ) );

		return $out;
	}

	/**
	 * Whether a method checks the secret header (key).
	 *
	 * @param string|null $method Method; the saved one when null.
	 */
	public static function uses_key( ?string $method = null ): bool {
		return in_array( $method ?? (string) self::get( 'method' ), array( self::METHOD_KEY, self::METHOD_BOTH ), true );
	}

	/**
	 * Whether a method checks Cloudflare's IP addresses.
	 *
	 * @param string|null $method Method; the saved one when null.
	 */
	public static function uses_ip( ?string $method = null ): bool {
		return in_array( $method ?? (string) self::get( 'method' ), array( self::METHOD_IP, self::METHOD_BOTH ), true );
	}

	/**
	 * The method for a set of ticked checks ("key", "ip" or both), or '' when
	 * none is ticked.
	 *
	 * @param array<int, mixed> $parts Ticked checks.
	 */
	public static function method_from_parts( array $parts ): string {
		$key = in_array( self::METHOD_KEY, $parts, true );
		$ip  = in_array( self::METHOD_IP, $parts, true );
		if ( $key && $ip ) {
			return self::METHOD_BOTH;
		}
		return $key ? self::METHOD_KEY : ( $ip ? self::METHOD_IP : '' );
	}

	/**
	 * Whether a header name is safe to use (letters, digits and hyphens, not a reserved name).
	 *
	 * @param string $name Header name.
	 */
	public static function is_valid_header_name( string $name ): bool {
		if ( ! preg_match( '/^[A-Za-z][A-Za-z0-9-]{1,62}[A-Za-z0-9]$/', $name ) ) {
			return false;
		}
		$reserved = array( 'host', 'content-length', 'content-type', 'cookie', 'authorization', 'connection', 'x-forwarded-for', 'x-real-ip', 'true-client-ip' );
		$lower    = strtolower( $name );
		return ! in_array( $lower, $reserved, true ) && 0 !== strpos( $lower, 'cf-' );
	}

	/**
	 * Clean a list of IP addresses: valid, normalised, unique, without loopback.
	 *
	 * @param array<int, mixed> $ips Raw values.
	 * @return string[]
	 */
	public static function sanitize_ips( array $ips ): array {
		$out = array();
		foreach ( $ips as $ip ) {
			$normal = IpUtils::normalize( (string) $ip );
			if ( null !== $normal && ! IpUtils::is_loopback( $normal ) ) {
				$out[] = $normal;
			}
		}
		return array_values( array_unique( $out ) );
	}

	/**
	 * Clean a hostname, or return an empty string.
	 *
	 * @param string $host Raw host.
	 */
	public static function sanitize_host( string $host ): string {
		$host = strtolower( trim( $host ) );
		return preg_match( '/^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$/', $host ) ? $host : '';
	}

	/**
	 * Pick a value from an allowed list.
	 *
	 * @param mixed    $value    Raw value.
	 * @param string[] $allowed  Allowed values.
	 * @param string   $fallback Default.
	 */
	private static function choice( $value, array $allowed, string $fallback ): string {
		return in_array( $value, $allowed, true ) ? (string) $value : $fallback;
	}
}
