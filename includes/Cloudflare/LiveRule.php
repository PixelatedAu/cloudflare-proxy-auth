<?php
/**
 * Reads one of the account's own Cloudflare rules to show it.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock\Cloudflare;

use Pixelated\OriginLock\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * A custom or rate limiting rule as it is in Cloudflare now, read when a
 * manager opens an event. It is shown and never stored, cached or logged:
 * its expression can hold allowed IP addresses, secret paths or headers.
 */
final class LiveRule {

	/**
	 * Event source => ruleset phase that holds its rules.
	 */
	private const PHASES = array(
		'firewallcustom' => 'http_request_firewall_custom',
		'firewallrules'  => 'http_request_firewall_custom',
		'ratelimit'      => 'http_ratelimit',
	);

	/**
	 * Whether an event names a rule that can be read.
	 *
	 * @param string $source  Event source.
	 * @param string $rule_id Rule ID.
	 */
	public static function readable( string $source, string $rule_id ): bool {
		return isset( self::PHASES[ strtolower( $source ) ] ) && 1 === preg_match( '/^[a-f0-9]{32}$/i', $rule_id );
	}

	/**
	 * Read a rule.
	 *
	 * @param string $source  Event source.
	 * @param string $rule_id Rule ID.
	 * @return array{error: string, name: string, enabled: bool, action: string, expression: string, words: string} error is '', no_permission, absent or failed.
	 * @throws \Pixelated\OriginLock\Errors\OriginLockException When Cloudflare cannot be reached.
	 */
	public static function read( string $source, string $rule_id ): array {
		$out = array(
			'error'      => 'absent',
			'name'       => '',
			'enabled'    => true,
			'action'     => '',
			'expression' => '',
			'words'      => '',
		);
		if ( ! self::readable( $source, $rule_id ) ) {
			return $out;
		}
		$read = ApiClient::from_storage()->read_optional( '/zones/' . Settings::get( 'cf_zone_id' ) . '/rulesets/phases/' . self::PHASES[ strtolower( $source ) ] . '/entrypoint' );
		if ( '' !== $read['error'] ) {
			$out['error'] = in_array( $read['error'], array( 'no_permission', 'absent' ), true ) ? $read['error'] : 'failed';
			return $out;
		}
		foreach ( is_array( $read['result']['rules'] ?? null ) ? $read['result']['rules'] : array() as $rule ) {
			if ( is_array( $rule ) && 0 === strcasecmp( (string) ( $rule['id'] ?? '' ), $rule_id ) ) {
				return array(
					'error'      => '',
					'name'       => (string) ( $rule['description'] ?? '' ),
					'enabled'    => (bool) ( $rule['enabled'] ?? true ),
					'action'     => (string) ( $rule['action'] ?? '' ),
					'expression' => (string) ( $rule['expression'] ?? '' ),
					'words'      => self::words( (string) ( $rule['expression'] ?? '' ), (string) ( $rule['action'] ?? '' ), is_array( $rule['ratelimit'] ?? null ) ? $rule['ratelimit'] : array() ),
				);
			}
		}
		return $out;
	}

	/**
	 * A rule in plain words, for the few common shapes: conditions on the
	 * path and the country joined by "and", and a request limit. '' when any
	 * part is something else, so a rule is never half explained.
	 *
	 * @param string               $expression Rule expression.
	 * @param string               $action     Rule action.
	 * @param array<string, mixed> $limit      The rule's "ratelimit" part.
	 */
	public static function words( string $expression, string $action = 'block', array $limit = array() ): string {
		$conditions = self::conditions( $expression );
		if ( null === $conditions ) {
			return '';
		}
		$stop = '';
		if ( $limit ) {
			$requests = (int) ( $limit['requests_per_period'] ?? 0 );
			$period   = (int) ( $limit['period'] ?? 0 );
			if ( $requests < 1 || $period < 1 ) {
				return '';
			}
			/* translators: 1: number of requests, 2: time, e.g. "10 seconds" */
			array_unshift( $conditions, sprintf( __( 'one visitor sends more than %1$s requests in %2$s', 'pixelated-origin-lock' ), number_format_i18n( $requests ), self::duration( $period ) ) );
			$goes_on = (int) ( $limit['mitigation_timeout'] ?? 0 );
			/* translators: %s: time, e.g. "1 minute" */
			$stop = $goes_on > 0 ? ' ' . sprintf( __( 'It goes on doing so for %s.', 'pixelated-origin-lock' ), self::duration( $goes_on ) ) : '';
		}
		$when = implode( __( ', and ', 'pixelated-origin-lock' ), $conditions );
		if ( 'block' === $action ) {
			/* translators: %s: conditions, e.g. "the path is /wp-login.php, and the country is not Australia" */
			$text = __( 'This rule blocks requests when %s.', 'pixelated-origin-lock' );
		} elseif ( str_contains( $action, 'challenge' ) ) {
			/* translators: %s: conditions, e.g. "the path is /wp-login.php, and the country is not Australia" */
			$text = __( 'This rule shows a challenge when %s.', 'pixelated-origin-lock' );
		} else {
			/* translators: %s: conditions, e.g. "the path is /wp-login.php, and the country is not Australia" */
			$text = __( 'This rule applies when %s.', 'pixelated-origin-lock' );
		}
		return sprintf( $text, $when ) . $stop;
	}

	/**
	 * A number of seconds in words.
	 *
	 * @param int $seconds Seconds.
	 */
	private static function duration( int $seconds ): string {
		$minutes = intdiv( $seconds, MINUTE_IN_SECONDS );
		return 0 === $seconds % MINUTE_IN_SECONDS
			/* translators: %s: number of minutes */
			? sprintf( _n( '%s minute', '%s minutes', $minutes, 'pixelated-origin-lock' ), number_format_i18n( $minutes ) )
			/* translators: %s: number of seconds */
			: sprintf( _n( '%s second', '%s seconds', $seconds, 'pixelated-origin-lock' ), number_format_i18n( $seconds ) );
	}

	/**
	 * The conditions of an expression in words, or null when one of them is
	 * not about a path or a country.
	 *
	 * @param string $expression Rule expression.
	 * @return string[]|null
	 */
	private static function conditions( string $expression ): ?array {
		$rest = trim( $expression );
		if ( '' === $rest ) {
			return null;
		}
		// Brackets around a condition, or around them all, change nothing while
		// every one is joined by "and"; an "or" or a "not (…)" does not match.
		$out     = array();
		$path    = '(?:raw\.)?http\.request\.uri(?:\.path)?';
		$country = 'ip\.(?:src\.|geoip\.)country';
		$text    = '"((?:[^"\\\\]|\\\\.)*)"';
		$list    = '\{((?:\s*"[^"{}]*")+)\s*\}';
		do {
			if ( ! preg_match( "/^\(?\s*(not\s+)?(?:(starts_with|ends_with)\(\s*{$path}\s*,\s*{$text}\s*\)|({$path}|{$country})\s+(eq|==|ne|!=|contains|in)\s+(?:{$text}|{$list}))\s*\)?(?:\s+and\s+|$)/i", $rest, $m ) ) {
				return null;
			}
			$rest    = substr( $rest, strlen( $m[0] ) );
			$joined  = str_ends_with( rtrim( strtolower( $m[0] ) ), ' and' );
			$not     = '' !== $m[1];
			$is_path = '' !== $m[2] || ! str_starts_with( strtolower( $m[4] ), 'ip.' );
			$how     = strtolower( '' !== $m[2] ? $m[2] : $m[5] );
			if ( in_array( $how, array( 'ne', '!=' ), true ) ) {
				$not = ! $not;
			}
			$values = '' !== ( $m[7] ?? '' ) ? ( preg_match_all( '/"([^"]*)"/', $m[7], $all ) ? $all[1] : array() ) : array( stripslashes( '' !== $m[2] ? $m[3] : ( $m[6] ?? '' ) ) );
			if ( ! $is_path ) {
				if ( 'contains' === $how ) {
					return null;
				}
				$values = array_map( array( Activity::class, 'country_name' ), $values );
			}
			$value = implode( _x( ' or ', 'between values', 'pixelated-origin-lock' ), $values );
			$out[] = self::condition( $is_path, $how, $not, $value );
		} while ( $joined && '' !== $rest );
		return '' === $rest && ! $joined ? $out : null;
	}

	/**
	 * One condition.
	 *
	 * @param bool   $is_path Whether it is about the path (else the country).
	 * @param string $how     Operator or function.
	 * @param bool   $not     Whether it is negated.
	 * @param string $value   Value or values.
	 */
	private static function condition( bool $is_path, string $how, bool $not, string $value ): string {
		if ( ! $is_path ) {
			/* translators: %s: country or countries */
			return sprintf( $not ? __( 'the country is not %s', 'pixelated-origin-lock' ) : __( 'the country is %s', 'pixelated-origin-lock' ), $value );
		}
		switch ( $how ) {
			case 'contains':
				/* translators: %s: part of a path */
				return sprintf( $not ? __( 'the path does not contain %s', 'pixelated-origin-lock' ) : __( 'the path contains %s', 'pixelated-origin-lock' ), $value );
			case 'starts_with':
				/* translators: %s: part of a path */
				return sprintf( $not ? __( 'the path does not start with %s', 'pixelated-origin-lock' ) : __( 'the path starts with %s', 'pixelated-origin-lock' ), $value );
			case 'ends_with':
				/* translators: %s: part of a path */
				return sprintf( $not ? __( 'the path does not end with %s', 'pixelated-origin-lock' ) : __( 'the path ends with %s', 'pixelated-origin-lock' ), $value );
			default:
				/* translators: %s: path or paths */
				return sprintf( $not ? __( 'the path is not %s', 'pixelated-origin-lock' ) : __( 'the path is %s', 'pixelated-origin-lock' ), $value );
		}
	}
}
