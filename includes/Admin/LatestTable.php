<?php
/**
 * The "Latest" table on Cloudflare activity.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock\Admin;

use Pixelated\OriginLock\Access;
use Pixelated\OriginLock\Cloudflare\Activity;
use Pixelated\OriginLock\Cloudflare\BlockExplainer;
use Pixelated\OriginLock\Cloudflare\EventFilter;
use Pixelated\OriginLock\Cloudflare\RuleContext;

defined( 'ABSPATH' ) || exit;

/**
 * Every blocked request Cloudflare returned, newest first, with repeats
 * folded into a row.
 *
 * Every row is in the page; those outside the current page carry `hidden`,
 * so without JavaScript the page links (?latest=N) still work. With it,
 * admin.js sorts, filters and pages the rows in place, using the row's
 * data-* values (named after EventFilter's fields) and the same page links
 * (pages()).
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
	 * Address of the table with some filters.
	 *
	 * @param EventFilter $filter Filters.
	 * @param int         $page   Page of the table.
	 */
	public static function url( EventFilter $filter, int $page = 1 ): string {
		$args = $filter->params() + ( $page > 1 ? array( 'latest' => $page ) : array() );
		return Dashboard::url( Dashboard::ACTIVITY, $args ) . '#pxol-latest';
	}

	/**
	 * What each filter is called where it stands alone, such as on a chip.
	 *
	 * @return array<string, string> EventFilter field => name.
	 */
	public static function names(): array {
		return array(
			'when'    => __( 'When', 'pixelated-origin-lock' ),
			'request' => __( 'Request contains', 'pixelated-origin-lock' ),
			'path'    => __( 'Path', 'pixelated-origin-lock' ),
			'kind'    => __( 'Kind', 'pixelated-origin-lock' ),
			'country' => __( 'Country', 'pixelated-origin-lock' ),
			'ip'      => __( 'IP address', 'pixelated-origin-lock' ),
			'agent'   => __( 'Browser', 'pixelated-origin-lock' ),
			'action'  => __( 'What happened', 'pixelated-origin-lock' ),
			'feature' => __( 'Feature', 'pixelated-origin-lock' ),
			'rule'    => __( 'Rule', 'pixelated-origin-lock' ),
			'repeats' => __( 'Repeats of', 'pixelated-origin-lock' ),
		);
	}

	/**
	 * Print the section for some events: a row for each group of repeats, or,
	 * when the filter names one group, a row for each request in it.
	 *
	 * @param array<int, array<string, mixed>> $stopped Events that stopped a request.
	 * @param int                              $current Requested page.
	 * @param EventFilter                      $filter  Filters in use.
	 */
	public static function section( array $stopped, int $current, EventFilter $filter ): void {
		if ( ! isset( $filter->fields['repeats'] ) ) {
			self::render( Activity::repeats( $stopped ), $current, $filter );
			return;
		}
		$rows = array();
		foreach ( $filter->narrow( $stopped ) as $event ) {
			$rows = array_merge( $rows, Activity::repeats( array( $event ) ) );
		}
		self::render( $rows, $current, $filter );
	}

	/**
	 * Print the section: heading, chips for the filters in use, the summary
	 * admin.js fills in, the table with a filter under each column header,
	 * and the page links.
	 *
	 * @param array<int, array<string, mixed>> $rows    Activity::repeats(), newest first.
	 * @param int                              $current Requested page.
	 * @param EventFilter                      $filter  Filters in use.
	 */
	public static function render( array $rows, int $current, EventFilter $filter ): void {
		$per     = Activity::LATEST_PER_PAGE;
		$options = array_fill_keys( EventFilter::EXACT, array() );
		$days    = array();
		$matches = 0;
		$single  = isset( $filter->fields['repeats'] );
		$about   = $rows ? trim( $rows[0]['method'] . ' ' . $rows[0]['path'] ) : ''; // What the repeats have in common.
		foreach ( $rows as $i => $row ) {
			$rows[ $i ]['values']  = EventFilter::values( $row );
			$rows[ $i ]['what']    = BlockExplainer::action_text( (string) $row['action'] );
			$rows[ $i ]['request'] = trim( $row['method'] . ' ' . $row['path'] );
			$rows[ $i ]['place']   = Activity::country_name( (string) $row['country'] );
			$rows[ $i ]['hour']    = EventFilter::hour( (int) $row['time'] );
			$rows[ $i ]['at']      = $filter->matches( $row ) ? $matches++ : null;
			foreach ( $rows[ $i ]['values'] as $name => $value ) {
				$options[ $name ][ $value ] = self::option_label( $name, $value );
			}
			$day          = substr( $rows[ $i ]['hour'], 0, 10 );
			$days[ $day ] = EventFilter::when_label( $day );
		}
		foreach ( $options as $name => $list ) {
			unset( $options[ $name ][''] );
			// A link can name something that has since dropped out of the list.
			$chosen = $filter->fields[ $name ] ?? '';
			if ( '' !== $chosen ) {
				$options[ $name ][ $chosen ] = self::option_label( $name, $chosen );
			}
			asort( $options[ $name ], SORT_NATURAL | SORT_FLAG_CASE );
		}
		$total = max( 1, (int) ceil( $matches / $per ) );
		$page  = min( $total, max( 1, $current ) );

		echo '<div class="pxol-latest-section">';
		echo '<div class="pxol-latest-top"><div class="pxol-scroll-head"><h2 id="pxol-latest" tabindex="-1">' . esc_html__( 'Latest', 'pixelated-origin-lock' ) . '</h2>';
		echo '<div class="pxol-latest-tools">';
		if ( Access::current_user_can() ) {
			View::button( 'pxol_refresh_activity', __( 'Refresh', 'pixelated-origin-lock' ), 'secondary', array(), false, 'update' );
		}
		CsvExport::form( 'latest' );
		echo '</div></div>';
		echo '<p class="description">' . esc_html( $single ? __( 'Every request in this row of repeats, one by one. Choose a Ray ID™ to see why it was stopped. Remove the filter "Repeats of" to see the other requests again.', 'pixelated-origin-lock' ) : self::about() ) . '</p>';
		echo '<p class="description"><span class="pxol-updated">' . esc_html( Dashboard::updated_text( (array) Activity::last() ) ) . '</span> <span class="pxol-latest-message" role="status"></span></p>';
		// The filters in use belong to the CSV form, so a download has the same ones.
		foreach ( self::names() as $name => $label ) {
			echo '<input type="hidden" form="pxol-csv-latest" autocomplete="off" name="' . esc_attr( EventFilter::PARAM . '[' . $name . ']' ) . '" data-pxol-filter="' . esc_attr( $name ) . '" data-pxol-name="' . esc_attr( $label ) . '" value="' . esc_attr( $filter->fields[ $name ] ?? '' ) . '">';
		}
		self::chips( $filter, $about );
		echo '</div>';
		echo '<div class="pxol-latest-summary" hidden></div>';
		// Right above the row it opens. Shown by admin.js, which applies the filters.
		echo '<div class="pxol-latest-bar" hidden><button type="button" class="button pxol-filters-button" aria-expanded="false" aria-controls="pxol-latest-filters"><span class="dashicons dashicons-filter" aria-hidden="true"></span> ' . esc_html__( 'Filters', 'pixelated-origin-lock' ) . '</button></div>';

		// Roles are written out, because small screens show the rows as cards and changing display drops them in some browsers.
		echo '<table role="table" class="widefat pxol-latest" aria-labelledby="pxol-latest" data-pxol-per-page="' . esc_attr( (string) $per ) . '"><thead role="rowgroup"><tr role="row" class="pxol-heads">';
		$heads = array(
			'when'    => array( __( 'When', 'pixelated-origin-lock' ), 'time' ),
			'request' => array( __( 'Request', 'pixelated-origin-lock' ), 'request' ),
			'visitor' => array( __( 'Visitor', 'pixelated-origin-lock' ), 'place' ),
			'what'    => array( __( 'What happened', 'pixelated-origin-lock' ), 'what' ),
			'why'     => array( __( 'Why', 'pixelated-origin-lock' ), 'rule' ),
			'ray'     => array( __( 'Ray ID™', 'pixelated-origin-lock' ), '' ),
		);
		foreach ( $heads as $name => list( $label, $sort ) ) {
			echo '<th role="columnheader" scope="col" class="pxol-col-' . esc_attr( $name ) . '"' . ( $sort ? ' data-pxol-sort="' . esc_attr( $sort ) . '"' : '' ) . ( 'time' === $sort ? ' aria-sort="descending"' : '' ) . '>' . esc_html( $label ) . '</th>';
		}
		echo '</tr><tr role="row" id="pxol-latest-filters" class="pxol-filter-row" hidden>';
		$periods = array();
		foreach ( EventFilter::PERIODS as $period ) {
			$periods[ $period ] = EventFilter::when_label( (string) $period );
		}
		$when = $filter->fields['when'] ?? '';
		if ( '' !== $when && ! isset( $periods[ $when ] ) ) {
			$days[ $when ] = EventFilter::when_label( $when );
			krsort( $days );
		}
		self::filter( 'when', $heads['when'][0], __( 'Any time', 'pixelated-origin-lock' ), array( array( 'when', '', $periods ), array( 'when', __( 'Days', 'pixelated-origin-lock' ), $days ) ), $filter );
		self::filter( 'request', $heads['request'][0], __( 'All', 'pixelated-origin-lock' ), array( array( 'kind', __( 'Kinds of request', 'pixelated-origin-lock' ), $options['kind'] ), array( 'path', __( 'Paths', 'pixelated-origin-lock' ), $options['path'] ) ), $filter, 'request' );
		self::filter( 'visitor', $heads['visitor'][0], __( 'All', 'pixelated-origin-lock' ), array( array( 'country', __( 'Countries', 'pixelated-origin-lock' ), $options['country'] ), array( 'ip', __( 'IP addresses', 'pixelated-origin-lock' ), $options['ip'] ), array( 'agent', __( 'Browsers and tools', 'pixelated-origin-lock' ), $options['agent'] ) ), $filter );
		self::filter( 'what', $heads['what'][0], __( 'All', 'pixelated-origin-lock' ), array( array( 'action', '', $options['action'] ) ), $filter );
		self::filter( 'why', $heads['why'][0], __( 'All', 'pixelated-origin-lock' ), array( array( 'feature', __( 'Cloudflare® features', 'pixelated-origin-lock' ), $options['feature'] ), array( 'rule', __( 'Rules', 'pixelated-origin-lock' ), $options['rule'] ) ), $filter );
		echo '<td role="cell"><button type="button" class="button" data-pxol-clear>' . esc_html__( 'Clear all', 'pixelated-origin-lock' ) . '</button></td>';
		echo '</tr></thead><tbody role="rowgroup">';
		$cell = static function ( string $name ) use ( $heads ): void {
			echo '<td role="cell" class="pxol-col-' . esc_attr( $name ) . '"><span class="pxol-cell-label">' . esc_html( $heads[ $name ][0] ) . '</span><div>';
		};
		foreach ( $rows as $row ) {
			$on    = null !== $row['at'] && intdiv( $row['at'], $per ) + 1 === $page;
			$count = (int) $row['count'];
			echo '<tr role="row" data-time="' . esc_attr( (string) (int) $row['time'] ) . '" data-hour="' . esc_attr( $row['hour'] ) . '" data-count="' . esc_attr( (string) $count ) . '" data-request="' . esc_attr( $row['request'] ) . '" data-what="' . esc_attr( $row['what'] ) . '" data-place="' . esc_attr( $row['place'] ) . '"';
			if ( $count > 1 ) {
				// Seconds before data-time, for the chart.
				echo ' data-before="' . esc_attr( implode( ' ', array_map( static fn( $time ) => (int) $row['time'] - $time, $row['times'] ) ) ) . '"';
			}
			foreach ( $row['values'] as $name => $value ) {
				echo ' data-' . esc_attr( $name ) . '="' . esc_attr( $value ) . '"';
			}
			echo ( $on ? ( 0 === $row['at'] % 2 ? ' class="alternate"' : '' ) : ' hidden' ) . '>';
			$cell( 'when' );
			$exact = (string) wp_date( 'D j M, H:i:s', (int) $row['time'] );
			echo $single ? esc_html( $exact ) : '<span title="' . esc_attr( $exact ) . '">' . esc_html( Dashboard::ago( (int) $row['time'] ) ) . '</span>';
			if ( $count > 1 ) {
				echo '<br><span class="pxol-badge pxol-badge-off pxol-repeat">' . esc_html(
					(int) $row['time'] - (int) $row['first'] < MINUTE_IN_SECONDS
						/* translators: %s: number of requests */
						? sprintf( _n( '%s time in a row', '%s times in a row', $count, 'pixelated-origin-lock' ), number_format_i18n( $count ) )
						/* translators: 1: number of requests, 2: time span, e.g. "3 mins" */
						: sprintf( _n( '%1$s time in %2$s', '%1$s times in %2$s', $count, 'pixelated-origin-lock' ), number_format_i18n( $count ), human_time_diff( (int) $row['first'], (int) $row['time'] ) )
				) . '</span>';
			}
			echo '</div></td>';
			$cell( 'request' );
			echo '<span class="pxol-request" title="' . esc_attr( $row['request'] ) . '"><code>' . esc_html( $row['request'] ) . '</code></span></div></td>';
			$cell( 'visitor' );
			echo esc_html( $row['place'] );
			if ( '' !== $row['values']['ip'] ) {
				$only = new EventFilter( array( 'ip' => $row['values']['ip'] ) );
				/* translators: %s: IP address */
				echo '<a class="pxol-latest-ip" data-pxol-narrow="ip" data-pxol-value="' . esc_attr( $row['values']['ip'] ) . '" href="' . esc_url( self::url( $only ) ) . '" title="' . esc_attr( sprintf( __( 'Show only requests from %s', 'pixelated-origin-lock' ), $row['values']['ip'] ) ) . '">' . esc_html( $row['values']['ip'] ) . '</a>';
			}
			echo '' !== $row['values']['agent'] ? '<span class="pxol-rule-note">' . esc_html( $row['values']['agent'] ) . '</span>' : '';
			echo '</div></td>';
			$cell( 'what' );
			echo esc_html( $row['what'] ) . '</div></td>';
			$cell( 'why' );
			$feature = BlockExplainer::source_name( (string) $row['source'] );
			$context = RuleContext::of( (string) $row['rule'], (string) $row['source'] )['text'];
			echo esc_html( $row['values']['rule'] );
			echo '<span class="pxol-rule-note">' . esc_html( '' !== $context ? $context : ( $feature !== $row['values']['rule'] ? $feature : '' ) ) . '</span>';
			View::original_values( $row, $row['request'] );
			echo '</div></td>';
			$cell( 'ray' );
			echo '<a class="pxol-ray-link" data-pxol-ray="' . esc_attr( $row['ray'] ) . '" data-pxol-rays="' . esc_attr( implode( ' ', $row['rays'] ) ) . '" href="' . esc_url( Dashboard::url( Dashboard::ACTIVITY, array( 'ray' => $row['ray'] ) ) . '#pxol-ray' ) . '"><code>' . esc_html( (string) $row['ray'] ) . '</code></a>';
			if ( $count > 1 ) {
				/* translators: %s: number of requests */
				echo '<br><a class="pxol-repeats" href="' . esc_url( self::url( new EventFilter( array( 'repeats' => $row['group'] ) ) ) ) . '">' . esc_html( sprintf( _n( 'See all %s', 'See all %s', $count, 'pixelated-origin-lock' ), number_format_i18n( $count ) ) ) . '<span class="screen-reader-text"> ' . esc_html( $row['request'] ) . '</span></a>';
			}
			echo '</div></td></tr>';
		}
		echo '<tr role="row" class="pxol-latest-none"' . ( $matches ? ' hidden' : '' ) . '><td role="cell" colspan="6">' . esc_html( $single && ! $rows ? __( 'These requests are no longer kept.', 'pixelated-origin-lock' ) : __( 'Nothing matches these filters.', 'pixelated-origin-lock' ) ) . '</td></tr>';
		echo '</tbody></table>';

		echo '<div class="pxol-latest-foot">';
		$first = $matches ? ( $page - 1 ) * $per + 1 : 0;
		echo '<p class="pxol-latest-count" aria-live="polite">' . esc_html( self::count_text( $first, min( $page * $per, $matches ), $matches ) ) . '</p>';
		echo '<nav class="pxol-pager" aria-label="' . esc_attr__( 'Pages of the latest list', 'pixelated-origin-lock' ) . '"' . ( $total < 2 ? ' hidden' : '' ) . '>';
		echo self::pager_links( $page, $total, $filter ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Escaped in pager_links().
		echo '</nav></div></div>';
	}

	/**
	 * What the table shows.
	 */
	private static function about(): string {
		$days = (int) \Pixelated\OriginLock\Settings::get( 'activity_days' );
		/* translators: %d: number of days */
		return sprintf( _n( 'Requests Cloudflare® stopped and listed, kept for %d day.', 'Requests Cloudflare® stopped and listed, kept for %d days.', $days, 'pixelated-origin-lock' ), $days )
			/* translators: %s: number of requests */
			. ' ' . sprintf( __( 'After an attack the list can go back less far: it holds the newest %s.', 'pixelated-origin-lock' ), number_format_i18n( \Pixelated\OriginLock\Cloudflare\EventHistory::LIMIT ) )
			. ' ' . __( 'Choose a Ray ID™ to see why, then use the arrows to step through the others. Repeats of a request within a few minutes share a row: choose "See all" to list them. The CSV has a line for each.', 'pixelated-origin-lock' );
	}

	/**
	 * Print the filters in use, each with a link that removes it. admin.js
	 * rebuilds them as filters change.
	 *
	 * @param EventFilter $filter Filters in use.
	 * @param string      $about  The request whose repeats are shown, if they are.
	 */
	private static function chips( EventFilter $filter, string $about ): void {
		$names = self::names();
		echo '<div class="pxol-chips"' . ( $filter->fields ? '' : ' hidden' ) . '><ul>';
		foreach ( $filter->fields as $name => $value ) {
			$text = 'repeats' === $name ? self::option_label( 'path', $about ) : self::option_label( $name, $value );
			echo '<li class="pxol-chip"><span>' . esc_html( $names[ $name ] ) . ': <strong>' . esc_html( $text ) . '</strong></span><a href="' . esc_url( self::url( new EventFilter( array_diff_key( $filter->fields, array( $name => '' ) ) ) ) ) . '" data-pxol-remove="' . esc_attr( $name ) . '" aria-label="'
				/* translators: %s: filter, e.g. "Country: China" */
				. esc_attr( sprintf( __( 'Remove the filter "%s"', 'pixelated-origin-lock' ), $names[ $name ] . ': ' . $text ) ) . '"><span class="dashicons dashicons-no-alt" aria-hidden="true"></span></a></li>';
		}
		echo '</ul><a class="pxol-clear-all" data-pxol-clear href="' . esc_url( self::url( new EventFilter( array() ) ) ) . '">' . esc_html__( 'Clear all', 'pixelated-origin-lock' ) . '</a>';
		echo '<a class="pxol-back" href="' . esc_url( Dashboard::url( Dashboard::TRENDS ) ) . '">' . esc_html__( 'Back to Trends', 'pixelated-origin-lock' ) . '</a></div>';
	}

	/**
	 * How a filter's choice reads.
	 *
	 * @param string $name  Field.
	 * @param string $value Value.
	 */
	private static function option_label( string $name, string $value ): string {
		switch ( $name ) {
			case 'action':
				return 'challenged' === $value ? __( 'Challenged', 'pixelated-origin-lock' ) : __( 'Blocked', 'pixelated-origin-lock' );
			case 'kind':
				return BlockExplainer::kinds()[ $value ]['label'] ?? $value;
			case 'feature':
				return BlockExplainer::source_name( $value );
			case 'country':
				return Activity::country_name( $value );
			case 'when':
				return EventFilter::when_label( $value );
			default:
				return mb_strlen( $value ) > 60 ? mb_substr( $value, 0, 59 ) . '…' : $value;
		}
	}

	/**
	 * Print the filter under a column header: a select, which admin.js turns
	 * into a box to type in. One can hold several fields that say much the
	 * same, such as a kind of request and a path; a choice replaces them all.
	 *
	 * @param string                                                                $name   Column.
	 * @param string                                                                $label  Its header.
	 * @param string                                                                $all    The choice that filters nothing.
	 * @param array<int, array{0: string, 1: string, 2: array<int|string, string>}> $groups EventFilter field, heading or '', and value => label.
	 * @param EventFilter                                                           $filter Filters in use.
	 * @param string                                                                $typed  Field that takes any typed text, or ''.
	 */
	private static function filter( string $name, string $label, string $all, array $groups, EventFilter $filter, string $typed = '' ): void {
		$id     = 'pxol-filter-' . $name;
		$fields = array_unique( array_merge( array_column( $groups, 0 ), array_filter( array( $typed ) ) ) );
		echo '<td role="cell"><label for="' . esc_attr( $id ) . '">' . esc_html( $label ) . '</label>';
		echo '<select id="' . esc_attr( $id ) . '" autocomplete="off" data-pxol-fields="' . esc_attr( implode( ' ', $fields ) ) . '"' . ( $typed ? ' data-pxol-typed="' . esc_attr( $typed ) . '"' : '' ) . '><option value="">' . esc_html( $all ) . '</option>';
		foreach ( $groups as list( $field, $heading, $options ) ) {
			if ( ! $options ) {
				continue;
			}
			echo '' !== $heading ? '<optgroup label="' . esc_attr( $heading ) . '">' : '';
			foreach ( $options as $value => $text ) {
				echo '<option value="' . esc_attr( $field . ':' . $value ) . '"' . selected( $filter->fields[ $field ] ?? '', (string) $value, false ) . '>' . esc_html( $text ) . '</option>';
			}
			echo '' !== $heading ? '</optgroup>' : '';
		}
		echo '</select></td>';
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
	 * @param int         $page   Current page.
	 * @param int         $total  Number of pages.
	 * @param EventFilter $filter Filters in use.
	 */
	public static function pager_links( int $page, int $total, EventFilter $filter ): string {
		$url  = static fn( int $n ): string => esc_url( self::url( $filter, $n ) );
		$html = '<a class="button pxol-page-end"' . ( 1 === $page ? ' aria-disabled="true"' : ' href="' . $url( 1 ) . '"' ) . '>' . esc_html__( 'First', 'pixelated-origin-lock' ) . '</a>';
		foreach ( self::pages( $page, $total ) as $n ) {
			if ( null === $n ) {
				$html .= '<span class="pxol-page-gap" aria-hidden="true">…</span>';
			} elseif ( $n === $page ) {
				$html .= '<a class="button button-primary" href="' . $url( $n ) . '" aria-current="page" data-pxol-page="' . esc_attr( (string) $n ) . '">' . esc_html( number_format_i18n( $n ) ) . '</a>';
			} else {
				$html .= '<a class="button" href="' . $url( $n ) . '">' . esc_html( number_format_i18n( $n ) ) . '</a>';
			}
		}
		$html .= '<a class="button pxol-page-end"' . ( $total === $page ? ' aria-disabled="true"' : ' href="' . $url( $total ) . '"' ) . '>' . esc_html__( 'Last', 'pixelated-origin-lock' ) . '</a>';
		return $html;
	}
}
