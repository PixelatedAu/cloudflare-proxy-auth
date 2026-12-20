<?php
/**
 * Column chart of blocked requests for the WordPress dashboard widget.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock\Admin;

use Pixelated\OriginLock\Cloudflare\Activity;
use Pixelated\OriginLock\Logger;
use Pixelated\OriginLock\Settings;

/**
 * Blocked requests per day for the last two weeks: what Cloudflare® blocked
 * (from the activity snapshot, when the token can read analytics) stacked
 * with what Origin Lock blocked itself (from the log). Plain HTML and CSS,
 * with a table for screen readers.
 */
final class BlocksChart {

	public const DAYS = 14;

	/**
	 * The series to draw, each a label and a date => count|null list.
	 *
	 * @return array<string, array{label: string, days: array<string, int|null>}>
	 */
	public static function series(): array {
		$series     = array();
		$cloudflare = Activity::daily_blocks( self::DAYS );
		if ( null !== $cloudflare ) {
			$series['cloudflare'] = array(
				'label' => __( 'Blocked by Cloudflare®', 'pixelated-origin-lock' ),
				'days'  => $cloudflare,
			);
		}
		$retention        = max( 1, (int) Settings::get( 'log_retention_days' ) );
		$since            = time() - min( self::DAYS + 1, $retention ) * DAY_IN_SECONDS;
		$series['origin'] = array(
			'label' => Settings::MODE_ENFORCE === Settings::get( 'mode' )
				? __( 'Blocked by Origin Lock', 'pixelated-origin-lock' )
				: __( 'Origin Lock would have blocked', 'pixelated-origin-lock' ),
			'days'  => Activity::by_day( Logger::hourly_counts( Logger::CH_ENFORCEMENT, $since ), time() - $retention * DAY_IN_SECONDS, self::DAYS ),
		);
		return $series;
	}

	/**
	 * A round number at or above the largest total, for the scale.
	 *
	 * @param int $max Largest total.
	 */
	public static function scale( int $max ): int {
		return ColumnChart::scale( $max );
	}

	/**
	 * Print the chart, or nothing when there is nothing to show.
	 *
	 * @param array<string, array{label: string, days: array<string, int|null>}>|null $series      Series; read when null.
	 * @param string                                                                  $labelled_by Id of a heading that names the chart (no caption of its own then).
	 */
	public static function render( ?array $series = null, string $labelled_by = '' ): void {
		$series  = $series ?? self::series();
		$dates   = array_keys( (array) reset( $series )['days'] );
		$count   = count( $dates );
		$columns = array();
		foreach ( $dates as $i => $date ) {
			$time             = (int) strtotime( $date . ' 12:00:00' );
			$columns[ $date ] = array(
				'name' => (string) wp_date( get_option( 'date_format' ), $time, new \DateTimeZone( 'UTC' ) ),
				'x'    => 0 === $i % 2 || $count - 1 === $i ? (string) wp_date( 'j', $time, new \DateTimeZone( 'UTC' ) ) : '',
			);
		}
		$classes = array(
			'cloudflare' => 'pxol-s1',
			'origin'     => 'pxol-s2',
		);
		$draw    = array();
		foreach ( $series as $key => $one ) {
			$draw[ $key ] = array(
				'label'  => $one['label'],
				'class'  => $classes[ $key ] ?? 'pxol-s1',
				'values' => $one['days'],
			);
		}
		ColumnChart::render(
			array(
				'series'        => $draw,
				'columns'       => $columns,
				'title'         => __( 'Blocked requests, last 14 days', 'pixelated-origin-lock' ),
				'labelled_by'   => $labelled_by,
				'table_caption' => __( 'Blocked requests per day', 'pixelated-origin-lock' ),
				'table_head'    => __( 'Date', 'pixelated-origin-lock' ),
			)
		);
	}

	/**
	 * Styles for the chart (the plugin's stylesheet only loads on its own pages).
	 */
	public static function styles(): string {
		return ColumnChart::styles();
	}
}
