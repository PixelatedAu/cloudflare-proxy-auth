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
		if ( $max <= 4 ) {
			return 4;
		}
		$magnitude = 10 ** (int) floor( log10( $max ) );
		foreach ( array( 1, 2, 5, 10 ) as $step ) {
			if ( $max <= $step * $magnitude ) {
				return (int) ( $step * $magnitude );
			}
		}
		return 10 * $magnitude;
	}

	/**
	 * Print the chart, or nothing when there is nothing to show.
	 *
	 * @param array<string, array{label: string, days: array<string, int|null>}>|null $series      Series; read when null.
	 * @param string                                                                  $labelled_by Id of a heading that names the chart (no caption of its own then).
	 */
	public static function render( ?array $series = null, string $labelled_by = '' ): void {
		$series = $series ?? self::series();
		$dates  = array_keys( (array) reset( $series )['days'] );
		$totals = array();
		foreach ( $dates as $date ) {
			$values          = array_map( static fn( $s ) => $s['days'][ $date ] ?? null, $series );
			$known           = array_filter( $values, static fn( $v ) => null !== $v );
			$totals[ $date ] = $known ? array_sum( $known ) : null;
		}
		if ( ! array_filter( $totals, static fn( $t ) => null !== $t ) ) {
			return;
		}
		$top    = self::scale( (int) max( array_map( 'intval', $totals ) ) );
		$colors = array(
			'cloudflare' => 'pxol-s1',
			'origin'     => 'pxol-s2',
		);

		if ( '' !== $labelled_by ) {
			echo '<figure class="pxol-chart" aria-labelledby="' . esc_attr( $labelled_by ) . '">';
		} else {
			echo '<figure class="pxol-chart">';
			echo '<figcaption class="pxol-chart-title">' . esc_html__( 'Blocked requests, last 14 days', 'pixelated-origin-lock' ) . '</figcaption>';
		}

		// Legend with each series' total: names never depend on colour alone.
		echo '<ul class="pxol-chart-legend">';
		foreach ( $series as $key => $one ) {
			$sum = array_sum( array_filter( $one['days'], static fn( $v ) => null !== $v ) );
			echo '<li><span class="pxol-chart-swatch ' . esc_attr( $colors[ $key ] ?? 'pxol-s1' ) . '" aria-hidden="true"></span>' . esc_html( $one['label'] ) . ' <strong>' . esc_html( number_format_i18n( $sum ) ) . '</strong></li>';
		}
		echo '</ul>';

		echo '<div class="pxol-chart-plot" aria-hidden="true">';
		$half = $top / 2;
		echo '<div class="pxol-chart-axis"><span>' . esc_html( number_format_i18n( $top ) ) . '</span><span>' . esc_html( number_format_i18n( $half, $top % 2 ? 1 : 0 ) ) . '</span><span>0</span></div>';
		echo '<div class="pxol-chart-cols">';
		$count = count( $dates );
		foreach ( $dates as $i => $date ) {
			$time  = (int) strtotime( $date . ' 12:00:00' );
			$label = wp_date( get_option( 'date_format' ), $time, new \DateTimeZone( 'UTC' ) );
			$tip   = array( $label );
			foreach ( $series as $one ) {
				$value = $one['days'][ $date ] ?? null;
				/* translators: 1: series name, 2: number */
				$tip[] = sprintf( __( '%1$s: %2$s', 'pixelated-origin-lock' ), $one['label'], null === $value ? __( 'no data yet', 'pixelated-origin-lock' ) : number_format_i18n( $value ) );
			}
			$edge = 0 === $i ? ' is-first' : ( $count - 1 === $i ? ' is-last' : '' );
			echo '<div class="pxol-chart-col' . esc_attr( $edge ) . ( null === $totals[ $date ] ? ' is-empty' : '' ) . '" data-tip="' . esc_attr( implode( "\n", $tip ) ) . '">';
			echo '<div class="pxol-chart-stack">';
			foreach ( $series as $key => $one ) {
				$value = (int) ( $one['days'][ $date ] ?? 0 );
				if ( $value > 0 ) {
					echo '<span class="pxol-chart-seg ' . esc_attr( $colors[ $key ] ?? 'pxol-s1' ) . '" style="height:' . esc_attr( (string) round( 100 * $value / $top, 2 ) ) . '%"></span>';
				}
			}
			echo '</div>';
			$day = wp_date( 'j', $time, new \DateTimeZone( 'UTC' ) );
			echo '<span class="pxol-chart-x">' . esc_html( 0 === $i % 2 || $count - 1 === $i ? (string) $day : '' ) . '</span>';
			echo '</div>';
		}
		echo '</div></div>';

		// The same numbers as a table, for screen readers.
		echo '<table class="screen-reader-text"><caption>' . esc_html__( 'Blocked requests per day', 'pixelated-origin-lock' ) . '</caption><thead><tr><th scope="col">' . esc_html__( 'Date', 'pixelated-origin-lock' ) . '</th>';
		foreach ( $series as $one ) {
			echo '<th scope="col">' . esc_html( $one['label'] ) . '</th>';
		}
		echo '</tr></thead><tbody>';
		foreach ( $dates as $date ) {
			echo '<tr><th scope="row">' . esc_html( (string) wp_date( get_option( 'date_format' ), (int) strtotime( $date . ' 12:00:00' ), new \DateTimeZone( 'UTC' ) ) ) . '</th>';
			foreach ( $series as $one ) {
				$value = $one['days'][ $date ] ?? null;
				echo '<td>' . esc_html( null === $value ? __( 'no data yet', 'pixelated-origin-lock' ) : number_format_i18n( $value ) ) . '</td>';
			}
			echo '</tr>';
		}
		echo '</tbody></table>';
		echo '</figure>';
	}

	/**
	 * Styles for the chart (the plugin's stylesheet only loads on its own pages).
	 */
	public static function styles(): string {
		return '.pxol-chart{margin:12px 0 16px}'
			. '.pxol-chart-title{font-weight:600;margin-bottom:6px}'
			. '.pxol-chart-legend{display:flex;flex-wrap:wrap;gap:4px 16px;margin:0 0 10px}'
			. '.pxol-chart-legend li{display:flex;align-items:center;gap:6px;margin:0}'
			. '.pxol-chart-swatch{width:10px;height:10px;border-radius:2px;display:inline-block}'
			. '.pxol-s1{background:#257de0}.pxol-s2{background:#f47230}'
			. '.pxol-chart-plot{display:flex;gap:6px;height:130px}'
			. '.pxol-chart-axis{display:flex;flex-direction:column;justify-content:space-between;text-align:right;font-size:11px;color:#646970;padding-bottom:18px;line-height:1;min-width:24px}'
			. '.pxol-chart-axis span{transform:translateY(-1px)}'
			. '.pxol-chart-cols{flex:1;display:flex;gap:2px;position:relative;background:linear-gradient(#dcdcde,#dcdcde) 0 0/100% 1px no-repeat,linear-gradient(#f0f0f1,#f0f0f1) 0 calc(50% - 9px)/100% 1px no-repeat}'
			. '.pxol-chart-col{flex:1;display:flex;flex-direction:column;position:relative;min-width:0}'
			. '.pxol-chart-stack{flex:1;display:flex;flex-direction:column-reverse;gap:2px;border-bottom:1px solid #8c8f94}'
			. '.pxol-chart-seg{display:block;min-height:2px;margin:0 15%}'
			. '.pxol-chart-stack .pxol-chart-seg:last-child{border-radius:4px 4px 0 0}'
			. '.pxol-chart-col.is-empty .pxol-chart-stack{border-bottom-style:dashed}'
			. '.pxol-chart-x{height:18px;font-size:11px;color:#646970;text-align:center;line-height:18px}'
			. '.pxol-chart-col:hover{background:rgba(0,0,0,.04)}'
			. '.pxol-chart-col:hover::after{content:attr(data-tip);white-space:pre;position:absolute;bottom:100%;left:50%;transform:translateX(-50%);background:#1d2327;color:#fff;font-size:12px;line-height:1.5;padding:6px 8px;border-radius:4px;z-index:2;pointer-events:none}'
			. '.pxol-chart-col.is-first:hover::after{left:0;transform:none}'
			. '.pxol-chart-col.is-last:hover::after{left:auto;right:0;transform:none}'
			. '@media (forced-colors:active){.pxol-chart-seg{border:1px solid CanvasText}}';
	}
}
