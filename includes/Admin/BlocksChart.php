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
use Pixelated\OriginLock\Access;
use Pixelated\OriginLock\Logger;
use Pixelated\OriginLock\Pause;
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
	 * @param bool $challenged Whether to include what Cloudflare® challenged.
	 * @return array<string, array{label: string, days: array<string, int|null>}>
	 */
	public static function series( bool $challenged = false ): array {
		$series     = array();
		$cloudflare = Activity::daily_blocks( self::DAYS );
		if ( null !== $cloudflare ) {
			$series['cloudflare'] = array(
				'label' => __( 'Blocked by Cloudflare®', 'pixelated-origin-lock' ),
				'days'  => $cloudflare,
			);
		}
		$asked = $challenged ? Activity::daily_challenges( self::DAYS ) : null;
		if ( null !== $asked ) {
			$series['challenged'] = array(
				'label' => __( 'Challenged by Cloudflare®', 'pixelated-origin-lock' ),
				'days'  => $asked,
			);
		}
		$retention        = max( 1, (int) Settings::get( 'log_retention_days' ) );
		$since            = time() - min( self::DAYS + 1, $retention ) * DAY_IN_SECONDS;
		$series['origin'] = array(
			'label' => self::origin_label(),
			'days'  => Activity::by_day( Logger::blocked_hourly( $since ), time() - $retention * DAY_IN_SECONDS, self::DAYS ),
		);
		return $series;
	}

	/**
	 * The name of Origin Lock's own series; the asterisk points to footnote().
	 */
	public static function origin_label(): string {
		return __( 'Bypassed Cloudflare®*', 'pixelated-origin-lock' );
	}

	/**
	 * What the "Bypassed Cloudflare®*" series counts, printed under its chart.
	 *
	 * Worded for whether blocking is on right now (enforce mode, not paused);
	 * with the .htaccess layer, says what is not counted. Only people who
	 * manage the plugin are pointed to the log (others cannot open it), and
	 * only while blocked requests are logged.
	 */
	public static function footnote(): string {
		$blocking = Settings::MODE_ENFORCE === Settings::get( 'mode' ) && ! Pause::active();
		$text     = $blocking
			? __( '* Direct requests to this web server, bypassing the Cloudflare® firewall. Origin Lock blocked them unless Origin Lock protection was off, in monitor mode or paused.', 'pixelated-origin-lock' )
			: __( '* Direct requests to this web server, bypassing the Cloudflare® firewall because protection was off, in monitor mode or paused.', 'pixelated-origin-lock' );
		$html     = esc_html( $text );
		if ( $blocking && Settings::LAYER_HTACCESS === Settings::get( 'layer' ) ) {
			$html .= ' ' . esc_html__( 'Requests the web server blocks through .htaccess never reach WordPress, so they are not counted here.', 'pixelated-origin-lock' );
		}
		if ( Access::current_user_can() && Settings::get( 'log_blocked' ) ) {
			$link  = '<a href="' . esc_url( Admin::url( Admin::PAGE_LOGS, array( 'channel' => Logger::CH_ENFORCEMENT ) ) ) . '">' . esc_html__( 'Origin Lock > Logs (area "Blocking")', 'pixelated-origin-lock' ) . '</a>';
			$html .= ' ' . sprintf(
				/* translators: %s: link to the log, "Origin Lock > Logs (area "Blocking")" */
				esc_html__( 'Each one is listed in %s.', 'pixelated-origin-lock' ),
				$link
			);
		}
		return '<p class="description pxol-chart-footnote">' . $html . '</p>';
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
			'challenged' => 'pxol-s3',
		);
		$draw    = array();
		foreach ( $series as $key => $one ) {
			$draw[ $key ] = array(
				'label'  => $one['label'],
				'class'  => $classes[ $key ] ?? 'pxol-s1',
				'values' => $one['days'],
			);
		}
		$drawn = ColumnChart::render(
			array(
				'series'        => $draw,
				'columns'       => $columns,
				'title'         => __( 'Blocked requests, last 14 days', 'pixelated-origin-lock' ),
				'labelled_by'   => $labelled_by,
				'table_caption' => isset( $series['challenged'] ) ? __( 'Blocked and challenged requests per day', 'pixelated-origin-lock' ) : __( 'Blocked requests per day', 'pixelated-origin-lock' ),
				'table_head'    => __( 'Date', 'pixelated-origin-lock' ),
			)
		);
		if ( $drawn && isset( $series['origin'] ) ) {
			echo self::footnote(); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Escaped in footnote().
		}
	}

	/**
	 * Styles for the chart (the plugin's stylesheet only loads on its own pages).
	 */
	public static function styles(): string {
		return ColumnChart::styles();
	}
}
