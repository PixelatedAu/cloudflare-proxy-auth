<?php
/**
 * Plugin settings storage.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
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

	public const UNIT_HOURS = 'hours';
	public const UNIT_DAYS  = 'days';
	public const UNIT_WEEKS = 'weeks';

	/**
	 * Shortest and longest automatic rotation interval. Rotation runs from the
	 * hourly task, and the old key is accepted for an hour after a change,
	 * so an hour is the shortest that works reliably.
	 */
	public const ROTATE_MIN = HOUR_IN_SECONDS;
	public const ROTATE_MAX = 90 * DAY_IN_SECONDS;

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
			'rotate_daily'         => true, // Automatic rotation on or off (the name is kept from when it was always daily).
			'rotate_every'         => 1,
			'rotate_unit'          => self::UNIT_DAYS,
			'server_ips'           => array(),
			'cf_zone_id'           => '',
			'cf_zone_name'         => '',
			'cf_account_id'        => '',
			'peer_var'             => '',
			'cf_rule_hosts'        => array(),
			'ip_auto_refresh'      => true,
			'log_level'            => Logger::INFO,
			'log_retention_days'   => 30,
			'log_blocked'          => true,
			'activity_days'        => 30, // How long Cloudflare events are kept (EventHistory).
			'log_logins'           => true,
			'login_days'           => 30,
			'visitor_ips'          => false, // Read, keep and show visitors' IP addresses (Activity, LoginRecord).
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

		$out['rotate_daily'] = ! empty( $input['rotate_daily'] );
		$out['rotate_unit']  = self::choice( $input['rotate_unit'] ?? null, array_keys( self::rotation_units() ), $defaults['rotate_unit'] );
		$out['rotate_every'] = (int) ( $input['rotate_every'] ?? $defaults['rotate_every'] );
		if ( ! self::rotation_valid( $out['rotate_every'], $out['rotate_unit'] ) ) {
			$out['rotate_every'] = $defaults['rotate_every'];
			$out['rotate_unit']  = $defaults['rotate_unit'];
		}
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

		$out['activity_days'] = max( 7, min( 90, (int) ( $input['activity_days'] ?? $defaults['activity_days'] ) ) );
		$out['login_days']    = max( 1, min( 365, (int) ( $input['login_days'] ?? $defaults['login_days'] ) ) );
		$out['log_logins']    = ! empty( $input['log_logins'] );
		$out['visitor_ips']   = ! empty( $input['visitor_ips'] );

		$out['server_ips'] = self::sanitize_ips( (array) ( $input['server_ips'] ?? array() ) );

		$zone_id           = strtolower( (string) ( $input['cf_zone_id'] ?? '' ) );
		$out['cf_zone_id'] = preg_match( '/^[a-f0-9]{32}$/', $zone_id ) ? $zone_id : '';

		$account_id           = strtolower( (string) ( $input['cf_account_id'] ?? '' ) );
		$out['cf_account_id'] = preg_match( '/^[a-f0-9]{32}$/', $account_id ) ? $account_id : '';
		$out['peer_var']      = self::choice( $input['peer_var'] ?? null, \Pixelated\OriginLock\Probe::PEER_VARS, '' );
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
	 * Rotation units and their length in seconds.
	 *
	 * @return array<string, int>
	 */
	public static function rotation_units(): array {
		return array(
			self::UNIT_HOURS => HOUR_IN_SECONDS,
			self::UNIT_DAYS  => DAY_IN_SECONDS,
			self::UNIT_WEEKS => WEEK_IN_SECONDS,
		);
	}

	/**
	 * Whether a rotation interval is allowed (whole number, 1 hour to 90 days).
	 *
	 * @param int    $every Number of units.
	 * @param string $unit  hours|days|weeks.
	 */
	public static function rotation_valid( int $every, string $unit ): bool {
		$units = self::rotation_units();
		if ( $every < 1 || ! isset( $units[ $unit ] ) ) {
			return false;
		}
		$seconds = $every * $units[ $unit ];
		return $seconds >= self::ROTATE_MIN && $seconds <= self::ROTATE_MAX;
	}

	/**
	 * The saved rotation interval in seconds.
	 */
	public static function rotation_seconds(): int {
		$settings = self::all();
		return (int) $settings['rotate_every'] * ( self::rotation_units()[ $settings['rotate_unit'] ] ?? DAY_IN_SECONDS );
	}

	/**
	 * The saved rotation interval in words, e.g. "every day", "every 6 hours".
	 */
	public static function rotation_label(): string {
		$settings = self::all();
		$every    = (int) $settings['rotate_every'];
		if ( 1 === $every ) {
			$single = array(
				self::UNIT_HOURS => __( 'every hour', 'pixelated-origin-lock' ),
				self::UNIT_DAYS  => __( 'every day', 'pixelated-origin-lock' ),
				self::UNIT_WEEKS => __( 'every week', 'pixelated-origin-lock' ),
			);
			return $single[ $settings['rotate_unit'] ] ?? $single[ self::UNIT_DAYS ];
		}
		$plural = array(
			/* translators: %s: number of hours */
			self::UNIT_HOURS => _n( 'every %s hour', 'every %s hours', $every, 'pixelated-origin-lock' ),
			/* translators: %s: number of days */
			self::UNIT_DAYS  => _n( 'every %s day', 'every %s days', $every, 'pixelated-origin-lock' ),
			/* translators: %s: number of weeks */
			self::UNIT_WEEKS => _n( 'every %s week', 'every %s weeks', $every, 'pixelated-origin-lock' ),
		);
		return sprintf( $plural[ $settings['rotate_unit'] ] ?? $plural[ self::UNIT_DAYS ], number_format_i18n( $every ) );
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
