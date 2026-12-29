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
	public const EXACT = array( 'action', 'kind', 'feature', 'rule', 'path', 'country', 'ip', 'agent' );

	/**
	 * How far back "when" may reach, in seconds. It can also name one of the
	 * site's days ("2026-12-24") or an hour of it ("2026-12-24 14").
	 */
	public const PERIODS = array( HOUR_IN_SECONDS, 6 * HOUR_IN_SECONDS, DAY_IN_SECONDS, 3 * DAY_IN_SECONDS, WEEK_IN_SECONDS, 2 * WEEK_IN_SECONDS );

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
		foreach ( array_merge( self::EXACT, array( 'request', 'when', 'repeats' ) ) as $name ) {
			$value = is_array( $fields ) && is_scalar( $fields[ $name ] ?? null ) ? self::plain( (string) $fields[ $name ] ) : '';
			if ( '' === $value || ( 'when' === $name && ! self::valid_when( $value ) ) || ( 'repeats' === $name && ! preg_match( '/^[a-f0-9]{0,32}-[a-f0-9]{12}$/', $value ) ) ) {
				continue;
			}
			$clean[ $name ] = $value;
		}
		$this->fields = $clean;
	}

	/**
	 * Whether a value of "when" is one of PERIODS, a day or an hour.
	 *
	 * @param string $value Value.
	 */
	private static function valid_when( string $value ): bool {
		return in_array( $value, array_map( 'strval', self::PERIODS ), true ) || 1 === preg_match( '/^\d{4}-\d{2}-\d{2}( \d{2})?$/', $value );
	}

	/**
	 * The hour a time belongs to, as "when" writes it. Cloudflare counts by
	 * the hour in UTC; in a time zone half an hour off, "14" starts at 14:30.
	 *
	 * @param int $time Unix time.
	 */
	public static function hour( int $time ): string {
		return (string) wp_date( 'Y-m-d H', $time - $time % HOUR_IN_SECONDS );
	}

	/**
	 * How a value of "when" reads.
	 *
	 * @param string $value Value.
	 */
	public static function when_label( string $value ): string {
		$periods = array(
			HOUR_IN_SECONDS     => __( 'Last hour', 'pixelated-origin-lock' ),
			6 * HOUR_IN_SECONDS => __( 'Last 6 hours', 'pixelated-origin-lock' ),
			DAY_IN_SECONDS      => __( 'Last 24 hours', 'pixelated-origin-lock' ),
			3 * DAY_IN_SECONDS  => __( 'Last 3 days', 'pixelated-origin-lock' ),
			WEEK_IN_SECONDS     => __( 'Last 7 days', 'pixelated-origin-lock' ),
			2 * WEEK_IN_SECONDS => __( 'Last 14 days', 'pixelated-origin-lock' ),
		);
		if ( isset( $periods[ $value ] ) ) {
			return $periods[ $value ];
		}
		$start = \DateTimeImmutable::createFromFormat( '!Y-m-d H', substr( $value . ' 00', 0, 13 ), wp_timezone() );
		if ( ! $start ) {
			return $value;
		}
		$time = $start->getTimestamp();
		$day  = (string) wp_date( 'D j M', $time );
		if ( 10 === strlen( $value ) ) {
			return $day;
		}
		$from = $time + ( HOUR_IN_SECONDS - $time % HOUR_IN_SECONDS ) % HOUR_IN_SECONDS;
		/* translators: 1: date, 2: hour range, e.g. "14:00–15:00" */
		return sprintf( __( '%1$s, %2$s', 'pixelated-origin-lock' ), $day, wp_date( 'H:i', $from ) . '–' . wp_date( 'H:i', $from + HOUR_IN_SECONDS ) );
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
				'ip'      => (string) ( $event['ip'] ?? '' ), // Events stored before 0.10.0 have none.
				'agent'   => UserAgent::label( (string) ( $event['agent'] ?? '' ) ),
			)
		);
	}

	/**
	 * Whether an event passes every filter. "repeats" (one row of
	 * Activity::repeats()) is not about a single event: see narrow().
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
		$when = $this->fields['when'] ?? '';
		if ( ctype_digit( $when ) ? (int) $event['time'] < ( $now ?? time() ) - (int) $when : ! str_starts_with( self::hour( (int) $event['time'] ), $when ) ) {
			return false;
		}
		return ! isset( $this->fields['request'] ) || false !== mb_stripos( trim( $event['method'] . ' ' . $event['path'] ), $this->fields['request'] );
	}

	/**
	 * The events to choose from: all of them, or those of one row of repeats.
	 *
	 * @param array<int, array<string, mixed>> $stopped Events that stopped a request.
	 * @return array<int, array<string, mixed>>
	 */
	public function narrow( array $stopped ): array {
		return isset( $this->fields['repeats'] ) ? Activity::repeats_of( $stopped, $this->fields['repeats'] ) : $stopped;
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
