<?php
/**
 * Column and bar charts in plain HTML and CSS.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock\Admin;

/**
 * Draws the plugin's charts without a chart library: stacked columns with a
 * legend, a hover tip per column and the same numbers as a table for screen
 * readers; and horizontal share bars. Colours never carry meaning alone:
 * every series is named in the legend and every value is in the table.
 */
final class ColumnChart {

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
	 * Print a stacked column chart, or nothing when no column has data.
	 *
	 * The chart's keys: series (key => label, class, values by column,
	 * bottom first), columns (key => name for the tip and table, x for the
	 * axis label, in order), title (caption, unless labelled_by names a
	 * heading), labelled_by, table_caption, table_head and dense (many thin
	 * columns without gaps).
	 *
	 * @param array<string, mixed> $chart The chart.
	 * @return bool Whether anything was drawn (nothing when no column is known).
	 */
	public static function render( array $chart ): bool {
		$series  = (array) $chart['series'];
		$columns = (array) $chart['columns'];
		$totals  = array();
		foreach ( array_keys( $columns ) as $col ) {
			$values         = array_map( static fn( $s ) => $s['values'][ $col ] ?? null, $series );
			$known          = array_filter( $values, static fn( $v ) => null !== $v );
			$totals[ $col ] = $known ? array_sum( $known ) : null;
		}
		if ( ! array_filter( $totals, static fn( $t ) => null !== $t ) ) {
			return false;
		}
		$top         = self::scale( (int) max( array_map( 'intval', $totals ) ) );
		$labelled_by = (string) ( $chart['labelled_by'] ?? '' );
		$no_data     = __( 'no data yet', 'pixelated-origin-lock' );

		$class = 'pxol-chart' . ( empty( $chart['dense'] ) ? '' : ' is-dense' );
		if ( '' !== $labelled_by ) {
			echo '<figure class="' . esc_attr( $class ) . '" aria-labelledby="' . esc_attr( $labelled_by ) . '">';
		} else {
			echo '<figure class="' . esc_attr( $class ) . '">';
			echo '<figcaption class="pxol-chart-title">' . esc_html( (string) ( $chart['title'] ?? '' ) ) . '</figcaption>';
		}

		// Legend with each series' total: names never depend on colour alone.
		echo '<ul class="pxol-chart-legend">';
		foreach ( $series as $one ) {
			$sum = array_sum( array_filter( $one['values'], static fn( $v ) => null !== $v ) );
			echo '<li><span class="pxol-chart-swatch ' . esc_attr( $one['class'] ) . '" aria-hidden="true"></span>' . esc_html( $one['label'] ) . ' <strong>' . esc_html( number_format_i18n( $sum ) ) . '</strong></li>';
		}
		echo '</ul>';

		echo '<div class="pxol-chart-plot" aria-hidden="true">';
		$half = $top / 2;
		echo '<div class="pxol-chart-axis"><span>' . esc_html( number_format_i18n( $top ) ) . '</span><span>' . esc_html( number_format_i18n( $half, $top % 2 ? 1 : 0 ) ) . '</span><span>0</span></div>';
		echo '<div class="pxol-chart-cols">';
		$count = count( $columns );
		$zone  = max( 1, (int) ceil( $count / 8 ) ); // Columns near the edges show their tip inwards.
		$i     = 0;
		foreach ( $columns as $col => $column ) {
			$tip = array( $column['name'] );
			foreach ( $series as $one ) {
				$value = $one['values'][ $col ] ?? null;
				/* translators: 1: series name, 2: number */
				$tip[] = sprintf( __( '%1$s: %2$s', 'pixelated-origin-lock' ), $one['label'], null === $value ? $no_data : number_format_i18n( $value ) );
			}
			$edge = $i < $zone ? ' is-first' : ( $i >= $count - $zone ? ' is-last' : '' );
			echo '<div class="pxol-chart-col' . esc_attr( $edge ) . ( null === $totals[ $col ] ? ' is-empty' : '' ) . '" data-tip="' . esc_attr( implode( "\n", $tip ) ) . '">';
			echo '<div class="pxol-chart-stack">';
			foreach ( $series as $one ) {
				$value = (int) ( $one['values'][ $col ] ?? 0 );
				if ( $value > 0 ) {
					echo '<span class="pxol-chart-seg ' . esc_attr( $one['class'] ) . '" style="height:' . esc_attr( (string) round( 100 * $value / $top, 2 ) ) . '%"></span>';
				}
			}
			echo '</div>';
			echo '<span class="pxol-chart-x">' . esc_html( (string) $column['x'] ) . '</span>';
			echo '</div>';
			++$i;
		}
		echo '</div></div>';

		// The same numbers as a table, for screen readers.
		// In a hidden box: a table will not shrink to the 1px of screen-reader-text, and would make the page taller.
		echo '<div class="screen-reader-text"><table><caption>' . esc_html( (string) ( $chart['table_caption'] ?? '' ) ) . '</caption><thead><tr><th scope="col">' . esc_html( (string) ( $chart['table_head'] ?? '' ) ) . '</th>';
		foreach ( $series as $one ) {
			echo '<th scope="col">' . esc_html( $one['label'] ) . '</th>';
		}
		echo '</tr></thead><tbody>';
		foreach ( $columns as $col => $column ) {
			echo '<tr><th scope="row">' . esc_html( $column['name'] ) . '</th>';
			foreach ( $series as $one ) {
				$value = $one['values'][ $col ] ?? null;
				echo '<td>' . esc_html( null === $value ? $no_data : number_format_i18n( $value ) ) . '</td>';
			}
			echo '</tr>';
		}
		echo '</tbody></table></div>';
		echo '</figure>';
		return true;
	}

	/**
	 * A share as a short bar and a percentage, for a table cell. The bar is
	 * decoration: the percentage is the value.
	 *
	 * @param int    $part  Part.
	 * @param int    $whole Whole.
	 * @param string $color Colour class.
	 */
	public static function share_bar( int $part, int $whole, string $color = 'pxol-s1' ): string {
		$share = $whole > 0 ? 100 * $part / $whole : 0;
		$text  = $part < 1 || $whole < 1 ? '0%' : ( $share < 1 ? '<1%' : number_format_i18n( $share ) . '%' );
		return '<span class="pxol-share"><span class="pxol-share-track" aria-hidden="true"><span class="' . esc_attr( $color ) . '" style="width:' . esc_attr( (string) round( $share, 2 ) ) . '%"></span></span><span class="pxol-share-text">' . esc_html( $text ) . '</span></span>';
	}

	/**
	 * Colours by class, for the pie (drawn with a CSS gradient, not elements).
	 */
	private const COLORS = array(
		'pxol-s1' => '#257de0',
		'pxol-s2' => '#f47230',
		'pxol-s3' => '#8b5cf6',
		'pxol-s4' => '#c3c4c7',
		'pxol-s5' => '#1baf7a',
		'pxol-s6' => '#eda100',
		'pxol-s7' => '#e87ba4',
	);

	/**
	 * Print a pie chart of the parts of a whole, with a legend giving each
	 * part's number and share (the legend carries the values; the pie is
	 * hidden from screen readers). With $details, the pie is a button that
	 * opens a popover.
	 *
	 * @param array<int, array{label: string, class: string, value: int}> $parts       Parts, clockwise from the top.
	 * @param string                                                      $labelled_by Id of the heading that names it.
	 * @param string                                                      $details     Id of the popover the pie opens, or ''.
	 */
	public static function pie( array $parts, string $labelled_by, string $details = '' ): void {
		$whole = array_sum( array_map( static fn( $p ) => (int) $p['value'], $parts ) );
		if ( $whole < 1 ) {
			return;
		}
		$stops = array();
		$from  = 0.0;
		foreach ( $parts as $part ) {
			if ( $part['value'] < 1 ) {
				continue;
			}
			$to      = $from + 100 * $part['value'] / $whole;
			$stops[] = ( self::COLORS[ $part['class'] ] ?? '#c3c4c7' ) . ' ' . round( $from, 3 ) . '% ' . round( $to, 3 ) . '%';
			$from    = $to;
		}
		echo '<figure class="pxol-pie-chart" aria-labelledby="' . esc_attr( $labelled_by ) . '">';
		$style = 'background:conic-gradient(' . implode( ',', $stops ) . ')';
		if ( '' !== $details ) {
			echo '<button type="button" class="pxol-pie" popovertarget="' . esc_attr( $details ) . '" title="' . esc_attr__( 'Show the breakdown', 'pixelated-origin-lock' ) . '" aria-label="' . esc_attr__( 'Show the breakdown', 'pixelated-origin-lock' ) . '" style="' . esc_attr( $style ) . '"></button>';
		} else {
			echo '<div class="pxol-pie" aria-hidden="true" style="' . esc_attr( $style ) . '"></div>';
		}
		echo '<ul class="pxol-chart-legend pxol-pie-legend">';
		foreach ( $parts as $part ) {
			$share = 100 * $part['value'] / $whole;
			$text  = $part['value'] < 1 ? '0%' : ( $share < 0.1 ? '<0.1%' : number_format_i18n( $share, $share < 10 ? 1 : 0 ) . '%' );
			/* translators: 1: number of requests, 2: percentage */
			echo '<li><span class="pxol-chart-swatch ' . esc_attr( $part['class'] ) . '" aria-hidden="true"></span>' . esc_html( $part['label'] ) . ' <strong>' . esc_html( sprintf( __( '%1$s (%2$s)', 'pixelated-origin-lock' ), number_format_i18n( $part['value'] ), $text ) ) . '</strong></li>';
		}
		echo '</ul></figure>';
	}

	/**
	 * Styles for the charts (the plugin's stylesheet only loads on its own
	 * pages, so the dashboard widget prints these itself).
	 */
	public static function styles(): string {
		return '.pxol-chart{margin:12px 0 16px}'
			. '.pxol-chart-title{font-weight:600;margin-bottom:6px}'
			. '.pxol-chart-legend{display:flex;flex-wrap:wrap;gap:4px 16px;margin:0 0 10px}'
			. '.pxol-chart-legend li{display:flex;align-items:center;gap:6px;margin:0}'
			. '.pxol-chart-swatch{width:10px;height:10px;border-radius:2px;display:inline-block}'
			. '.pxol-s1{background:#257de0}.pxol-s2{background:#f47230}.pxol-s3{background:#8b5cf6}.pxol-s4{background:#c3c4c7}.pxol-s5{background:#1baf7a}.pxol-s6{background:#eda100}.pxol-s7{background:#e87ba4}'
			. '.pxol-chart-plot{display:flex;gap:6px;height:130px}'
			. '.pxol-chart-axis{display:flex;flex-direction:column;justify-content:space-between;text-align:right;font-size:11px;color:#646970;padding-bottom:18px;line-height:1;min-width:24px}'
			. '.pxol-chart-axis span{transform:translateY(-1px)}'
			. '.pxol-chart-cols{flex:1;display:flex;gap:2px;position:relative;background:linear-gradient(#dcdcde,#dcdcde) 0 0/100% 1px no-repeat,linear-gradient(#f0f0f1,#f0f0f1) 0 calc(50% - 9px)/100% 1px no-repeat}'
			. '.pxol-chart-col{flex:1;display:flex;flex-direction:column;position:relative;min-width:0}'
			. '.pxol-chart-stack{flex:1;display:flex;flex-direction:column-reverse;gap:2px;border-bottom:1px solid #8c8f94}'
			. '.pxol-chart-seg{display:block;min-height:2px;margin:0 15%}'
			. '.pxol-chart-stack .pxol-chart-seg:last-child{border-radius:4px 4px 0 0}'
			. '.pxol-chart-col.is-empty .pxol-chart-stack{border-bottom-style:dashed}'
			. '.pxol-chart-x{height:18px;font-size:11px;color:#646970;text-align:center;line-height:18px;white-space:nowrap;overflow:visible}'
			. '.pxol-chart.is-dense .pxol-chart-cols{gap:0}'
			. '.pxol-chart.is-dense .pxol-chart-stack{gap:0}'
			. '.pxol-chart.is-dense .pxol-chart-seg{margin:0;min-height:1px}'
			. '@media (min-width:783px){.pxol-chart.is-dense .pxol-chart-seg{margin-right:1px}}'
			. '.pxol-chart.is-dense .pxol-chart-stack .pxol-chart-seg:last-child{border-radius:1px 1px 0 0}'
			. '.pxol-chart.is-dense .pxol-chart-x{text-align:left}'
			. '.pxol-chart-col:hover{background:rgba(0,0,0,.06)}'
			. '.pxol-chart-col:hover::after{content:attr(data-tip);white-space:pre;position:absolute;bottom:100%;left:50%;transform:translateX(-50%);background:#1d2327;color:#fff;font-size:12px;line-height:1.5;padding:6px 8px;border-radius:4px;z-index:2;pointer-events:none}'
			. '.pxol-chart-col.is-first:hover::after{left:0;transform:none}'
			. '.pxol-chart-col.is-last:hover::after{left:auto;right:0;transform:none}'
			// Inline blocks with fixed widths, not flex: table cells size them the same in every browser.
			. '.pxol-share{display:inline-block;white-space:nowrap}'
			. '.pxol-share-track{display:inline-block;vertical-align:middle;width:80px;height:8px;background:#f0f0f1;border-radius:4px;overflow:hidden}'
			. '.pxol-share-track span{display:block;height:100%;min-width:2px;border-radius:4px}'
			. '.pxol-share-text{display:inline-block;vertical-align:middle;width:3.5em;margin-left:8px;text-align:right}'
			. 'th.pxol-share-col,td.pxol-share-col{width:1%;white-space:nowrap}'
			. '.pxol-pie-chart{display:flex;flex-wrap:wrap;align-items:center;gap:16px 24px;margin:12px 0 4px}'
			. '.pxol-pie{width:150px;height:150px;border-radius:50%;flex:none}'
			. 'button.pxol-pie{border:0;padding:0;cursor:pointer}'
			. 'button.pxol-pie:hover{filter:brightness(1.08)}'
			. 'button.pxol-pie:focus-visible{outline:2px solid #2271b1;outline-offset:3px}'
			. '.pxol-pie-legend{flex-direction:column;margin:0}'
			. '@media (forced-colors:active){.pxol-chart-seg,.pxol-share-track span{border:1px solid CanvasText}.pxol-pie{forced-color-adjust:none}}';
	}
}
