<?php
/**
 * Charts on the Cloudflare activity page.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock\Admin;

use Pixelated\OriginLock\Cloudflare\EventFilter;
use Pixelated\OriginLock\Logger;
use Pixelated\OriginLock\Settings;

/**
 * Requests stopped by hour (exact counts from the activity snapshot and the
 * log) and by feature (shares from the sampled Security Events).
 */
final class ActivityCharts {

	/**
	 * Rows of the heat map: the last 7 days of the site's calendar, today included.
	 */
	public const HEAT_DAYS = 7;

	/**
	 * Requests stopped in each hour of the last HEAT_DAYS days: what
	 * Cloudflare® blocked or challenged, and what bypassed it.
	 *
	 * Each hour is keyed as EventFilter writes it, so a cell can link to its
	 * requests. Hours to come, and hours before counting began, are null.
	 *
	 * @param array<string, mixed>|null $snapshot Activity snapshot.
	 * @param int|null                  $now      Current time (tests).
	 * @return array<string, array<string, array{stopped: int|null, bypassed: int|null}>> Day (Y-m-d) => hour (two digits) => counts, oldest day first.
	 */
	public static function heat( ?array $snapshot, ?int $now = null ): array {
		$now     = $now ?? time();
		$today   = ( new \DateTimeImmutable( '@' . $now ) )->setTimezone( wp_timezone() )->setTime( 0, 0 );
		$first   = $today->modify( '-' . ( self::HEAT_DAYS - 1 ) . ' days' );
		$start   = $first->getTimestamp();
		$counts  = array(
			array( (array) ( $snapshot['hours'] ?? array() ), (int) ( $snapshot['since'] ?? 0 ) ),
			array( (array) ( $snapshot['challenge_hours'] ?? array() ), (int) ( $snapshot['challenge_since'] ?? 0 ) ),
		);
		$origin  = Logger::blocked_hourly( $start );
		$kept    = $now - max( 1, (int) Settings::get( 'log_retention_days' ) ) * DAY_IN_SECONDS;
		$heat    = array();
		$nothing = array(
			'stopped'  => null,
			'bypassed' => null,
		);
		for ( $day = 0; $day < self::HEAT_DAYS; $day++ ) {
			for ( $hour = 0; $hour < 24; $hour++ ) {
				$heat[ $first->modify( "+$day days" )->format( 'Y-m-d' ) ][ sprintf( '%02d', $hour ) ] = $nothing;
			}
		}
		// Cloudflare counts by the hour in UTC, which can start at half past here.
		for ( $time = $start - $start % HOUR_IN_SECONDS; $time <= $now; $time += HOUR_IN_SECONDS ) {
			list( $date, $hour ) = explode( ' ', EventFilter::hour( $time ) );
			if ( ! isset( $heat[ $date ] ) ) {
				continue;
			}
			$cell = &$heat[ $date ][ $hour ]; // Two hours share one when the clocks go back.
			foreach ( $counts as list( $hours, $since ) ) {
				if ( $since && $time + HOUR_IN_SECONDS > $since ) {
					$cell['stopped'] = (int) $cell['stopped'] + (int) ( $hours[ $time ] ?? 0 );
				}
			}
			if ( $time + HOUR_IN_SECONDS > $kept ) {
				$cell['bypassed'] = (int) $cell['bypassed'] + (int) ( $origin[ $time ] ?? 0 );
			}
			unset( $cell );
		}
		return $heat;
	}

	/**
	 * How dark a cell of the heat map is: 0 for none, then 1 to 4. By the
	 * square root of its share of the busiest hour, so that one burst does
	 * not make every other hour look empty.
	 *
	 * @param int $count Requests in the hour.
	 * @param int $most  Requests in the busiest hour.
	 */
	public static function heat_level( int $count, int $most ): int {
		return $count < 1 || $most < 1 ? 0 : (int) min( 4, max( 1, ceil( 4 * sqrt( $count / $most ) ) ) );
	}

	/**
	 * Print the heat map: a table whose cells link to that hour's requests.
	 * admin.js makes it one tab stop moved through with the arrow keys, and
	 * writes the cell under the pointer or focus on the line below.
	 *
	 * @param array<string, array<string, array{stopped: int|null, bypassed: int|null}>> $heat From heat().
	 */
	public static function render_heat( array $heat ): void {
		$most = 0;
		foreach ( $heat as $hours ) {
			$most = max( $most, ...array_map( static fn( $cell ) => (int) $cell['stopped'], array_values( $hours ) ) );
		}
		echo '<a class="screen-reader-text pxol-skip" href="#pxol-heat-end">' . esc_html__( 'Skip the hours', 'pixelated-origin-lock' ) . '</a>';
		echo '<div class="pxol-heat-box"><table class="pxol-heat" aria-labelledby="pxol-heat-title"><thead><tr><td></td>';
		foreach ( array_keys( reset( $heat ) ) as $hour ) {
			echo '<th scope="col">' . esc_html( sprintf( '%02d', $hour ) ) . '</th>';
		}
		echo '</tr></thead><tbody>';
		foreach ( $heat as $date => $hours ) {
			echo '<tr><th scope="row">' . esc_html( EventFilter::when_label( $date ) ) . '</th>';
			foreach ( $hours as $hour => $cell ) {
				$when  = $date . ' ' . sprintf( '%02d', $hour );
				$count = $cell['stopped'];
				if ( null === $count && ! $cell['bypassed'] ) {
					echo '<td class="is-unknown"><span class="screen-reader-text">' . esc_html__( 'Not known', 'pixelated-origin-lock' ) . '</span></td>';
					continue;
				}
				$tip = EventFilter::when_label( $when ) . ': '
					/* translators: %s: number of requests */
					. sprintf( _n( '%s request stopped', '%s requests stopped', (int) $count, 'pixelated-origin-lock' ), number_format_i18n( (int) $count ) );
				if ( $cell['bypassed'] ) {
					/* translators: %s: number of requests */
					$tip .= ', ' . sprintf( __( '%s bypassed Cloudflare®*', 'pixelated-origin-lock' ), number_format_i18n( $cell['bypassed'] ) );
				}
				$text = $count >= 1000 ? number_format_i18n( $count / 1000 ) . 'k' : number_format_i18n( (int) $count );
				echo '<td class="pxol-heat-' . esc_attr( (string) self::heat_level( (int) $count, $most ) ) . ( $cell['bypassed'] ? ' has-bypassed' : '' ) . '" data-pxol-tip="' . esc_attr( $tip ) . '">';
				if ( $count ) {
					echo '<a href="' . esc_url( LatestTable::url( new EventFilter( array( 'when' => $when ) ) ) ) . '" aria-label="' . esc_attr( $tip ) . '">' . esc_html( $text ) . '</a>';
				} else {
					echo '<span>' . esc_html( $text ) . '</span>';
				}
				echo '</td>';
			}
			echo '</tr>';
		}
		echo '</tbody></table></div>';
		echo '<div class="pxol-heat-foot" id="pxol-heat-end"><span class="pxol-heat-tip" aria-hidden="true"></span><span class="pxol-heat-ramp" aria-hidden="true">' . esc_html__( 'Fewer', 'pixelated-origin-lock' );
		foreach ( range( 0, 4 ) as $level ) {
			echo ' <i class="pxol-heat-' . esc_attr( (string) $level ) . '"></i>';
		}
		echo ' ' . esc_html__( 'More', 'pixelated-origin-lock' ) . '</span></div>';
	}

	/**
	 * Requests stopped by each Cloudflare feature, for the pie. A feature
	 * keeps its colour and place whatever its share; the rarer ones, and
	 * those without a colour, make up "Other features".
	 *
	 * @param array<int, array{key: string, weight: int, source: string}> $sources Activity::summary()['sources'], all of them.
	 * @return array<int, array{label: string, class: string, value: int}>
	 */
	public static function feature_parts( array $sources ): array {
		$classes = array(
			'firewallmanaged' => 'pxol-s1',
			'firewallcustom'  => 'pxol-s2',
			'botfight'        => 'pxol-s3',
			'bic'             => 'pxol-s5',
			'securitylevel'   => 'pxol-s6',
			'ratelimit'       => 'pxol-s7',
		);
		$parts   = array();
		$other   = array();
		foreach ( $sources as $row ) {
			if ( isset( $classes[ $row['source'] ] ) ) {
				$parts[ $row['source'] ] = array(
					'label' => $row['key'],
					'class' => $classes[ $row['source'] ],
					'value' => $row['weight'],
				);
			} else {
				$other[] = $row;
			}
		}
		$parts = array_values( array_merge( array_intersect_key( $classes, $parts ), $parts ) );
		if ( $other ) {
			$parts[] = array(
				'label' => 1 === count( $other ) ? $other[0]['key'] : __( 'Other features', 'pixelated-origin-lock' ),
				'class' => 'pxol-s4',
				'value' => array_sum( array_column( $other, 'weight' ) ),
			);
		}
		return $parts;
	}
}
