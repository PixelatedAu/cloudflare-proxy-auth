<?php
/**
 * Tags of the Cloudflare managed rules.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock\Cloudflare;

use Pixelated\OriginLock\Errors\OriginLockException;
use Pixelated\OriginLock\Logger;
use Pixelated\OriginLock\Settings;
use Pixelated\OriginLock\Support\Store;

/**
 * Reads, once a day, the tags (such as "WordPress" or "sqli") Cloudflare
 * gives its managed rules, to add context to rule names on the activity
 * page. Managed rulesets can only be read through the account, so this
 * needs the optional Account WAF > Read permission. Only names and tags
 * are kept; security events carry the same names.
 */
final class RuleTags {

	public const OPTION = 'pxol_rule_tags';

	private const PHASE        = 'http_request_firewall_managed';
	private const MAX_RULESETS = 6;
	private const MAX_RULES    = 5000;

	/**
	 * The last read for the connected domain, or null.
	 *
	 * @return array<string, mixed>|null
	 */
	public static function last(): ?array {
		$last = Store::get( self::OPTION, null );
		return is_array( $last ) && ( $last['zone_id'] ?? '' ) === (string) Settings::get( 'cf_zone_id' ) ? $last : null;
	}

	/**
	 * Forget the tags (with the token).
	 */
	public static function forget(): void {
		Store::delete( self::OPTION );
	}

	/**
	 * Hourly task: refresh once a day.
	 */
	public static function scheduled_refresh(): void {
		$last = self::last();
		if ( ! $last || time() - (int) $last['time'] > DAY_IN_SECONDS - HOUR_IN_SECONDS ) {
			self::refresh();
		}
	}

	/**
	 * Read the tags now. A failed read keeps the ones already known, unless
	 * the permission is gone. Never throws.
	 *
	 * @return array<string, mixed>|null Result, or null when not connected.
	 */
	public static function refresh(): ?array {
		if ( ! Connector::connected() ) {
			return null;
		}
		$previous = self::last();
		$result   = array(
			'time'    => time(),
			'zone_id' => (string) Settings::get( 'cf_zone_id' ),
			'error'   => '',
			'tags'    => (array) ( $previous['tags'] ?? array() ),
		);
		try {
			$read            = self::read( Connector::account_id() );
			$result['error'] = $read['error'];
			if ( in_array( $read['error'], array( '', 'no_permission' ), true ) ) {
				$result['tags'] = $read['tags'];
			}
		} catch ( OriginLockException $e ) {
			$result['error'] = 'failed';
		}
		Store::set( self::OPTION, $result );
		Logger::log(
			Logger::INFO,
			Logger::CH_CLOUDFLARE,
			'Read the tags of the Cloudflare® managed rules.',
			array(
				'rules' => count( $result['tags'] ),
				'error' => $result['error'],
			)
		);
		return $result;
	}

	/**
	 * Read every managed ruleset the account can use.
	 *
	 * @param string $account Account ID.
	 * @return array{error: string, tags: array<string, string[]>} error as ApiClient::read_optional().
	 * @throws OriginLockException When Cloudflare could not be asked at all.
	 */
	private static function read( string $account ): array {
		$out = array(
			'error' => '',
			'tags'  => array(),
		);
		if ( '' === $account ) {
			$out['error'] = 'failed';
			return $out;
		}
		$api  = ApiClient::from_storage();
		$list = $api->read_optional( '/accounts/' . rawurlencode( $account ) . '/rulesets' );
		if ( '' !== $list['error'] ) {
			$out['error'] = $list['error'];
			return $out;
		}
		$ids = array();
		foreach ( is_array( $list['result'] ) ? $list['result'] : array() as $ruleset ) {
			if ( is_array( $ruleset ) && 'managed' === ( $ruleset['kind'] ?? '' ) && self::PHASE === ( $ruleset['phase'] ?? '' ) && preg_match( '/^[a-f0-9]{32}$/', (string) ( $ruleset['id'] ?? '' ) ) ) {
				$ids[] = (string) $ruleset['id'];
			}
		}
		foreach ( array_slice( $ids, 0, self::MAX_RULESETS ) as $id ) {
			$ruleset = $api->read_optional( '/accounts/' . rawurlencode( $account ) . '/rulesets/' . $id );
			if ( 'absent' === $ruleset['error'] ) {
				continue; // Listed, but not part of the plan.
			}
			if ( '' !== $ruleset['error'] ) {
				$out['error'] = $ruleset['error'];
				return $out;
			}
			self::collect( $out['tags'], $ruleset['result'] );
		}
		return $out;
	}

	/**
	 * Add a ruleset's names and tags. Rules sharing a name share their tags.
	 *
	 * @param array<string, string[]> $tags   Tags by rule key.
	 * @param mixed                   $result API result.
	 */
	private static function collect( array &$tags, $result ): void {
		$rules = is_array( $result ) && is_array( $result['rules'] ?? null ) ? $result['rules'] : array();
		foreach ( $rules as $rule ) {
			$key = is_array( $rule ) ? self::key( (string) ( $rule['description'] ?? '' ) ) : '';
			if ( '' === $key || ! is_array( $rule['categories'] ?? null ) || ( ! isset( $tags[ $key ] ) && count( $tags ) >= self::MAX_RULES ) ) {
				continue;
			}
			$found = array_map( static fn( $tag ) => substr( sanitize_key( (string) $tag ), 0, 60 ), array_filter( $rule['categories'], 'is_string' ) );
			$found = array_values( array_unique( array_merge( $tags[ $key ] ?? array(), array_filter( $found ) ) ) );
			if ( $found ) {
				$tags[ $key ] = array_slice( $found, 0, 12 );
			}
		}
	}

	/**
	 * A rule name as stored: cut like Activity::event() cuts it, then
	 * without differences in case or spacing.
	 *
	 * @param string $name Rule name.
	 */
	private static function key( string $name ): string {
		return strtolower( trim( (string) preg_replace( '/\s+/', ' ', substr( $name, 0, 200 ) ) ) );
	}

	/**
	 * A managed rule's tags, or an empty list when they are not known.
	 *
	 * @param string $name Rule name, as in the security event.
	 * @return string[]
	 */
	public static function of( string $name ): array {
		$last = self::last();
		return (array) ( $last['tags'][ self::key( $name ) ] ?? array() );
	}
}
