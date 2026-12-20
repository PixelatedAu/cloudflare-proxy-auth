<?php
/**
 * The "Latest" table on Cloudflare activity.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock\Admin;

use Pixelated\OriginLock\Cloudflare\Activity;
use Pixelated\OriginLock\Cloudflare\BlockExplainer;

defined( 'ABSPATH' ) || exit;

/**
 * Every blocked request Cloudflare returned, newest first, with repeats
 * folded into a row.
 *
 * Every row is in the page; those outside the current page carry `hidden`,
 * so without JavaScript the page links (?latest=N) still work. With it,
 * admin.js sorts, filters and pages the rows in place, using the row's
 * data-* values and the same page links (pages()).
 */
final class LatestTable {

	/**
	 * Page numbers to show, with null for a gap: the first two, the last
	 * two, and the current page with its neighbours ("1 2 … 7 8 9 … 15 16").
	 *
	 * @param int $current Current page.
	 * @param int $total   Number of pages.
	 * @return array<int, int|null>
	 */
	public static function pages( int $current, int $total ): array {
		$show = array();
		foreach ( array( 1, 2, $current - 1, $current, $current + 1, $total - 1, $total ) as $page ) {
			if ( $page >= 1 && $page <= $total ) {
				$show[ $page ] = true;
			}
		}
		ksort( $show );
		$out  = array();
		$last = 0;
		foreach ( array_keys( $show ) as $page ) {
			if ( $page > $last + 1 ) {
				$out[] = null;
			}
			$out[] = $page;
			$last  = $page;
		}
		return $out;
	}

	/**
	 * A Ray ID as shown: in full, with a short form ("a6…a2") that small
	 * screens show instead (CSS only; the full one stays for screen readers).
	 *
	 * @param string $ray Ray ID.
	 */
	public static function ray_html( string $ray ): string {
		$short = strlen( $ray ) > 6 ? substr( $ray, 0, 2 ) . '…' . substr( $ray, -2 ) : $ray;
		return '<code><span class="pxol-ray-full">' . esc_html( $ray ) . '</span><span class="pxol-ray-short" aria-hidden="true">' . esc_html( $short ) . '</span></code>';
	}

	/**
	 * Print the heading, filters, table and page links.
	 *
	 * @param array<int, array<string, mixed>> $rows    Activity::summary()['repeats'], newest first.
	 * @param int                              $current Requested page.
	 * @param callable                         $ago     Time => "5 mins ago".
	 */
	public static function render( array $rows, int $current, callable $ago ): void {
		$per   = Activity::LATEST_PER_PAGE;
		$total = max( 1, (int) ceil( count( $rows ) / $per ) );
		$page  = min( $total, max( 1, $current ) );
		$whats = array();
		foreach ( $rows as $i => $row ) {
			$rows[ $i ]['what']    = BlockExplainer::action_text( (string) $row['action'] ) . ': ' . ( '' !== $row['rule'] ? $row['rule'] : BlockExplainer::source_name( (string) $row['source'] ) );
			$rows[ $i ]['request'] = trim( $row['method'] . ' ' . $row['path'] );
			$whats[]               = $rows[ $i ]['what'];
		}
		$whats = array_unique( $whats );
		sort( $whats );

		echo '<h3 id="pxol-latest">' . esc_html__( 'Latest', 'pixelated-origin-lock' ) . '</h3>';
		echo '<p class="description">' . esc_html__( 'Choose a Ray ID™ to see what blocked it. Use the arrows in the window to step through the others. Repeats of the same request, blocked the same way within a few minutes, share a row.', 'pixelated-origin-lock' ) . '</p>';

		// Filters: shown by admin.js, which applies them.
		echo '<div class="pxol-latest-tools" hidden>';
		echo '<label>' . esc_html__( 'When', 'pixelated-origin-lock' ) . ' <select data-pxol-filter="time">';
		foreach (
			array(
				''                               => __( 'Any time', 'pixelated-origin-lock' ),
				(string) HOUR_IN_SECONDS         => __( 'Last hour', 'pixelated-origin-lock' ),
				(string) ( 6 * HOUR_IN_SECONDS ) => __( 'Last 6 hours', 'pixelated-origin-lock' ),
				(string) DAY_IN_SECONDS          => __( 'Last 24 hours', 'pixelated-origin-lock' ),
				(string) ( 3 * DAY_IN_SECONDS )  => __( 'Last 3 days', 'pixelated-origin-lock' ),
			) as $value => $label
		) {
			echo '<option value="' . esc_attr( (string) $value ) . '">' . esc_html( $label ) . '</option>';
		}
		echo '</select></label> ';
		echo '<label>' . esc_html__( 'Request', 'pixelated-origin-lock' ) . ' <input type="search" data-pxol-filter="request" placeholder="' . esc_attr__( 'e.g. wp-login', 'pixelated-origin-lock' ) . '"></label> ';
		echo '<label>' . esc_html__( 'What and why', 'pixelated-origin-lock' ) . ' <select data-pxol-filter="what"><option value="">' . esc_html__( 'All', 'pixelated-origin-lock' ) . '</option>';
		foreach ( $whats as $what ) {
			echo '<option value="' . esc_attr( $what ) . '">' . esc_html( $what ) . '</option>';
		}
		echo '</select></label> ';
		echo '<button type="button" class="button pxol-latest-clear">' . esc_html__( 'Clear', 'pixelated-origin-lock' ) . '</button>';
		echo '</div>';

		echo '<div class="pxol-scroll pxol-latest-box" role="region" tabindex="0" aria-labelledby="pxol-latest">';
		echo '<table class="widefat pxol-latest" data-pxol-per-page="' . esc_attr( (string) $per ) . '"><thead><tr>';
		echo '<th scope="col" data-pxol-sort="time" aria-sort="descending">' . esc_html__( 'When', 'pixelated-origin-lock' ) . '</th>';
		echo '<th scope="col" data-pxol-sort="request">' . esc_html__( 'Request', 'pixelated-origin-lock' ) . '</th>';
		echo '<th scope="col" data-pxol-sort="what">' . esc_html__( 'What and why', 'pixelated-origin-lock' ) . '</th>';
		echo '<th scope="col">' . esc_html__( 'Ray ID™', 'pixelated-origin-lock' ) . '</th>';
		echo '</tr></thead><tbody>';
		foreach ( $rows as $i => $row ) {
			$on    = intdiv( $i, $per ) + 1 === $page;
			$count = (int) $row['count'];
			echo '<tr data-time="' . esc_attr( (string) (int) $row['time'] ) . '" data-request="' . esc_attr( $row['request'] ) . '" data-what="' . esc_attr( $row['what'] ) . '"' . ( $on ? ( 0 === $i % 2 ? ' class="alternate"' : '' ) : ' hidden' ) . '>';
			echo '<td class="pxol-nowrap">' . esc_html( $ago( (int) $row['time'] ) );
			if ( $count > 1 ) {
				echo '<br><span class="pxol-badge pxol-badge-off pxol-repeat">' . esc_html(
					(int) $row['time'] - (int) $row['first'] < MINUTE_IN_SECONDS
						/* translators: %s: number of requests */
						? sprintf( _n( '%s time in a row', '%s times in a row', $count, 'pixelated-origin-lock' ), number_format_i18n( $count ) )
						/* translators: 1: number of requests, 2: time span, e.g. "3 mins" */
						: sprintf( _n( '%1$s time in %2$s', '%1$s times in %2$s', $count, 'pixelated-origin-lock' ), number_format_i18n( $count ), human_time_diff( (int) $row['first'], (int) $row['time'] ) )
				) . '</span>';
			}
			echo '</td>';
			echo '<td><code>' . esc_html( $row['request'] ) . '</code></td>';
			echo '<td>' . esc_html( $row['what'] ) . '</td>';
			echo '<td class="pxol-nowrap"><a class="pxol-ray-link" data-pxol-ray="' . esc_attr( $row['ray'] ) . '" data-pxol-rays="' . esc_attr( implode( ' ', $row['rays'] ) ) . '" href="' . esc_url( Admin::url( Admin::PAGE_ACTIVITY, array( 'ray' => $row['ray'] ) ) . '#pxol-ray' ) . '">' . self::ray_html( (string) $row['ray'] ) . '</a>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Escaped in ray_html().
			if ( $count > 1 ) {
				/* translators: %d: number of other Ray IDs */
				echo '<br><span class="pxol-small">' . esc_html( sprintf( _n( 'and %d more', 'and %d more', $count - 1, 'pixelated-origin-lock' ), $count - 1 ) ) . '</span>';
			}
			echo '</td></tr>';
		}
		echo '<tr class="pxol-latest-none" hidden><td colspan="4">' . esc_html__( 'Nothing matches these filters.', 'pixelated-origin-lock' ) . '</td></tr>';
		echo '</tbody></table></div>';

		echo '<div class="pxol-latest-foot">';
		$first = ( $page - 1 ) * $per + 1;
		echo '<p class="pxol-latest-count" aria-live="polite">' . esc_html( self::count_text( $first, min( $page * $per, count( $rows ) ), count( $rows ) ) ) . '</p>';
		echo '<nav class="pxol-pager" aria-label="' . esc_attr__( 'Pages of the latest list', 'pixelated-origin-lock' ) . '"' . ( $total < 2 ? ' hidden' : '' ) . '>';
		echo self::pager_links( $page, $total ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Escaped in pager_links().
		echo '</nav></div>';
	}

	/**
	 * "26–50 of 70".
	 *
	 * @param int $first First row shown.
	 * @param int $last  Last row shown.
	 * @param int $all   Rows in all.
	 */
	public static function count_text( int $first, int $last, int $all ): string {
		/* translators: 1: first row, 2: last row, 3: number of rows */
		return sprintf( __( '%1$s–%2$s of %3$s', 'pixelated-origin-lock' ), number_format_i18n( $first ), number_format_i18n( $last ), number_format_i18n( $all ) );
	}

	/**
	 * Page links for the page without JavaScript: First, numbers with gaps, Last.
	 *
	 * @param int $page  Current page.
	 * @param int $total Number of pages.
	 */
	public static function pager_links( int $page, int $total ): string {
		$url  = static fn( int $n ): string => esc_url( Admin::url( Admin::PAGE_ACTIVITY, array( 'latest' => $n ) ) . '#pxol-latest' );
		$html = '<a class="button pxol-page-end" href="' . $url( 1 ) . '"' . ( 1 === $page ? ' aria-disabled="true"' : '' ) . '>' . esc_html__( 'First', 'pixelated-origin-lock' ) . '</a>';
		foreach ( self::pages( $page, $total ) as $n ) {
			if ( null === $n ) {
				$html .= '<span class="pxol-page-gap" aria-hidden="true">…</span>';
			} elseif ( $n === $page ) {
				$html .= '<a class="button button-primary" href="' . $url( $n ) . '" aria-current="page">' . esc_html( number_format_i18n( $n ) ) . '</a>';
			} else {
				$html .= '<a class="button" href="' . $url( $n ) . '">' . esc_html( number_format_i18n( $n ) ) . '</a>';
			}
		}
		$html .= '<a class="button pxol-page-end" href="' . $url( $total ) . '"' . ( $total === $page ? ' aria-disabled="true"' : '' ) . '>' . esc_html__( 'Last', 'pixelated-origin-lock' ) . '</a>';
		return $html;
	}
}
