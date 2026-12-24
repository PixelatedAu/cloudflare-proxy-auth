<?php
/**
 * Filters for the "Latest" table on Cloudflare activity.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock\Cloudflare;

defined( 'ABSPATH' ) || exit;

/**
 * Which stored events to show or download.
 *
 * The page links (?pxol_filter[country]=US), the filter controls and the CSV
 * download all use the same field names, and admin.js applies the same rules
 * to the rows' data-* values, named after the fields.
 */
final class EventFilter {

	/**
	 * Request parameter that holds the fields.
	 */
	public const PARAM = 'pxol_filter';

	/**
	 * Fields that must equal the event's value (see values()).
	 */
	public const EXACT = array( 'action', 'kind', 'feature', 'rule', 'path', 'country' );

	/**
	 * How far back "since" may reach, in seconds.
	 */
	public const SINCE = array( HOUR_IN_SECONDS, 6 * HOUR_IN_SECONDS, DAY_IN_SECONDS, 3 * DAY_IN_SECONDS );

	/**
	 * The filters in use: field => value, without empty ones.
	 *
	 * @var array<string, string>
	 */
	public readonly array $fields;

	/**
	 * Set up from posted or linked fields; anything unknown is ignored.
	 *
	 * @param mixed $fields Field => value, unslashed.
	 */
	public function __construct( $fields = array() ) {
		$clean = array();
		foreach ( array_merge( self::EXACT, array( 'request', 'since' ) ) as $name ) {
			$value = is_array( $fields ) && is_scalar( $fields[ $name ] ?? null ) ? self::plain( (string) $fields[ $name ] ) : '';
			if ( '' === $value || ( 'since' === $name && ! in_array( (int) $value, self::SINCE, true ) ) ) {
				continue;
			}
			$clean[ $name ] = $value;
		}
		$this->fields = $clean;
	}

	/**
	 * From the current page address.
	 */
	public static function from_query(): self {
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Read-only filters; cleaned by plain(), as sanitize_text_field() would remove the %27 of an attacker's path.
		return new self( wp_unslash( $_GET[ self::PARAM ] ?? array() ) );
	}

	/**
	 * Text as compared: valid UTF-8 on one line, of limited length. It is
	 * only ever compared with stored events, and escaped when shown.
	 *
	 * @param string $text Text.
	 */
	private static function plain( string $text ): string {
		return trim( mb_substr( (string) preg_replace( '/[\x00-\x1f\x7f]+/', ' ', wp_check_invalid_utf8( $text ) ), 0, 300 ) );
	}

	/**
	 * An event's value for each exact field.
	 *
	 * @param array<string, mixed> $event Stored event.
	 * @return array<string, string>
	 */
	public static function values( array $event ): array {
		return array_map(
			array( self::class, 'plain' ),
			array(
				'action'  => str_contains( strtolower( (string) $event['action'] ), 'challenge' ) ? 'challenged' : 'blocked',
				'kind'    => BlockExplainer::kind( (string) $event['path'], (string) $event['rule'] ),
				'feature' => strtolower( (string) $event['source'] ),
				'rule'    => Activity::rule_name( $event ),
				'path'    => (string) $event['path'],
				'country' => (string) $event['country'],
			)
		);
	}

	/**
	 * Whether an event passes every filter.
	 *
	 * @param array<string, mixed> $event Stored event.
	 * @param int|null             $now   Current time.
	 */
	public function matches( array $event, ?int $now = null ): bool {
		$values = self::values( $event );
		foreach ( self::EXACT as $name ) {
			if ( isset( $this->fields[ $name ] ) && $this->fields[ $name ] !== $values[ $name ] ) {
				return false;
			}
		}
		if ( isset( $this->fields['since'] ) && (int) $event['time'] < ( $now ?? time() ) - (int) $this->fields['since'] ) {
			return false;
		}
		return ! isset( $this->fields['request'] ) || false !== mb_stripos( trim( $event['method'] . ' ' . $event['path'] ), $this->fields['request'] );
	}

	/**
	 * These filters as address parameters.
	 *
	 * @return array<string, array<string, string>>
	 */
	public function params(): array {
		return $this->fields ? array( self::PARAM => $this->fields ) : array();
	}
}
