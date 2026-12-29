<?php
/**
 * CSV downloads of the plugin's tables.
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
use Pixelated\OriginLock\Logger;

defined( 'ABSPATH' ) || exit;

/**
 * Builds and sends CSV files: the lists on Cloudflare activity in full (the
 * page shows the ten biggest), "Latest" and the logs with their filters.
 *
 * Paths, rule names and log messages come from outside, so text that a
 * spreadsheet would run as a formula is defused (cell()).
 */
final class CsvExport {

	public const ACTION = 'pxol_csv';

	/**
	 * Tables from the Cloudflare activity page, which administrators who do
	 * not manage the plugin can see too.
	 */
	public const ACTIVITY_TABLES = array( 'kinds', 'sources', 'paths', 'countries', 'agents', 'rules', 'latest' );

	/**
	 * Register the download handler.
	 */
	public static function register(): void {
		add_action( 'admin_post_' . self::ACTION, array( self::class, 'send' ) );
	}

	/**
	 * Whether the current user may download a table: whoever can see it.
	 *
	 * @param string $table Table.
	 */
	public static function allowed( string $table ): bool {
		if ( in_array( $table, self::ACTIVITY_TABLES, true ) ) {
			return Access::current_user_can() || Access::viewer();
		}
		return in_array( $table, array( 'logs', 'logins', 'ips' ), true ) && Access::current_user_can();
	}

	/**
	 * A form with a download button.
	 *
	 * @param string                $table   Table.
	 * @param string                $heading The table's heading, for an icon-only button; '' for a button with text.
	 * @param array<string, string> $fields  More hidden fields.
	 */
	public static function form( string $table, string $heading = '', array $fields = array() ): void {
		echo '<form method="post" class="pxol-csv" id="' . esc_attr( 'pxol-csv-' . $table ) . '" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '">';
		echo '<input type="hidden" name="action" value="' . esc_attr( self::ACTION ) . '">';
		echo '<input type="hidden" name="_pxol_nonce" value="' . esc_attr( wp_create_nonce( self::ACTION ) ) . '">'; // Not wp_nonce_field(): several forms on a page would repeat its id.
		foreach ( array( 'pxol_table' => $table ) + $fields as $name => $value ) {
			echo '<input type="hidden" name="' . esc_attr( $name ) . '" value="' . esc_attr( $value ) . '">';
		}
		$icon = '<span class="dashicons dashicons-download" aria-hidden="true"></span>';
		if ( '' === $heading ) {
			echo '<button type="submit" class="button pxol-csv-button">' . $icon . ' ' . esc_html__( 'Download CSV', 'pixelated-origin-lock' ) . '</button>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Fixed markup.
		} else {
			/* translators: %s: table heading */
			$label = sprintf( __( 'Download "%s" as CSV', 'pixelated-origin-lock' ), $heading );
			echo '<button type="submit" class="pxol-icon-button" title="' . esc_attr( $label ) . '">' . $icon . '<span class="screen-reader-text">' . esc_html( $label ) . '</span></button>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Fixed markup.
		}
		echo '</form>';
	}

	/**
	 * Answer a download request.
	 */
	public static function send(): void {
		$table = isset( $_POST['pxol_table'] ) ? sanitize_key( wp_unslash( $_POST['pxol_table'] ) ) : '';
		if ( ! self::allowed( $table ) || ! check_admin_referer( self::ACTION, '_pxol_nonce' ) ) {
			wp_die( esc_html__( 'You are not allowed to download this.', 'pixelated-origin-lock' ), 403 );
		}
		$host = (string) wp_parse_url( home_url(), PHP_URL_HOST );
		$name = 'origin-lock-' . $table . '-' . sanitize_file_name( $host ) . '-' . wp_date( 'Y-m-d' ) . '.csv';
		nocache_headers();
		header( 'Content-Type: text/csv; charset=utf-8' );
		header( 'Content-Disposition: attachment; filename="' . $name . '"' );
		header( 'X-Content-Type-Options: nosniff' );
		$out = fopen( 'php://output', 'w' ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- The response, not a file.
		if ( 'logs' === $table ) {
			$rows = self::log_rows(
				array(
					'level'   => isset( $_POST['level'] ) ? sanitize_key( wp_unslash( $_POST['level'] ) ) : '',
					'channel' => isset( $_POST['channel'] ) ? sanitize_key( wp_unslash( $_POST['channel'] ) ) : '',
					'search'  => isset( $_POST['s'] ) ? sanitize_text_field( wp_unslash( $_POST['s'] ) ) : '',
				)
			);
		} elseif ( 'logins' === $table ) {
			$rows = LoginsTable::csv();
		} else {
			$snapshot = Activity::last();
			// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Cleaned by EventFilter.
			$rows = self::activity_rows( $table, 'latest' === $table ? Activity::history() : (array) ( $snapshot['events'] ?? array() ), new EventFilter( wp_unslash( $_POST[ EventFilter::PARAM ] ?? array() ) ) );
		}
		self::write( $out, $rows );
		exit;
	}

	/**
	 * Write rows as CSV that spreadsheet programs open as UTF-8.
	 *
	 * @param resource                              $out  Stream.
	 * @param iterable<int, array<int, int|string>> $rows Rows, the header first.
	 */
	public static function write( $out, iterable $rows ): void {
		fwrite( $out, "\xEF\xBB\xBF" ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite -- The response, not a file.
		foreach ( $rows as $row ) {
			fputcsv( $out, array_map( array( self::class, 'cell' ), $row ), ',', '"', '' ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fputcsv -- The response, not a file.
		}
	}

	/**
	 * A cell's value. Spreadsheets run text that starts with one of these
	 * characters as a formula; a leading apostrophe makes it plain text.
	 *
	 * @param int|float|string $value Value.
	 * @return int|float|string
	 */
	public static function cell( $value ) {
		return is_string( $value ) && preg_match( '/^\s*[=+\-@\t\r|]/', $value ) ? "'" . $value : $value;
	}

	/**
	 * Rows of a table on Cloudflare activity.
	 *
	 * @param string                           $table  Table.
	 * @param array<int, array<string, mixed>> $events Stored events.
	 * @param EventFilter                      $filter Filters ("latest" only).
	 * @return array<int, array<int, int|float|string>> The header first.
	 */
	public static function activity_rows( string $table, array $events, EventFilter $filter ): array {
		if ( 'latest' === $table ) {
			return self::latest_rows( $filter->narrow( Activity::stopped_events( $events ) ), $filter );
		}
		$summary = Activity::summary( $events, PHP_INT_MAX );
		$total   = max( 1, $summary['weight'] );
		$counts  = static fn( array $row ): array => array( $row['weight'] - $row['challenged'], $row['challenged'], round( 100 * $row['weight'] / $total, 1 ) );
		$heads   = array( __( 'Blocked', 'pixelated-origin-lock' ), __( 'Challenged', 'pixelated-origin-lock' ), __( 'Share (%)', 'pixelated-origin-lock' ) );
		$out     = array();
		switch ( $table ) {
			case 'kinds':
				$out[] = array_merge( array( __( 'Kind', 'pixelated-origin-lock' ) ), $heads, array( __( 'What it means', 'pixelated-origin-lock' ) ) );
				foreach ( $summary['kind_rows'] as $row ) {
					$text  = BlockExplainer::kinds()[ $row['key'] ];
					$out[] = array_merge( array( $text['label'] ), $counts( $row ), array( $text['meaning'] ) );
				}
				break;
			case 'sources':
				$out[] = array_merge( array( __( 'Feature', 'pixelated-origin-lock' ) ), $heads, array( __( 'What it means', 'pixelated-origin-lock' ) ) );
				foreach ( $summary['sources'] as $row ) {
					$out[] = array_merge( array( $row['key'] ), $counts( $row ), array( RuleContext::of( '', $row['source'] )['text'] ) );
				}
				break;
			case 'paths':
				$out[] = array_merge( array( __( 'Path', 'pixelated-origin-lock' ), __( 'Part of the site', 'pixelated-origin-lock' ) ), $heads );
				foreach ( $summary['paths'] as $row ) {
					$out[] = array_merge( array( $row['key'], BlockExplainer::part_label( BlockExplainer::part( $row['key'] ) ) ), $counts( $row ) );
				}
				break;
			case 'countries':
				$out[] = array_merge( array( __( 'Country', 'pixelated-origin-lock' ), __( 'Country code', 'pixelated-origin-lock' ) ), $heads );
				foreach ( $summary['countries'] as $row ) {
					$out[] = array_merge( array( Activity::country_name( $row['key'] ), $row['key'] ), $counts( $row ) );
				}
				break;
			case 'ips':
			case 'agents':
				$out[] = array_merge( array( 'ips' === $table ? __( 'IP address', 'pixelated-origin-lock' ) : __( 'Browser or tool', 'pixelated-origin-lock' ) ), $heads );
				foreach ( $summary[ $table ] as $row ) {
					$out[] = array_merge( array( $row['key'] ), $counts( $row ) );
				}
				break;
			case 'rules':
				$out[] = array_merge( array( __( 'Rule', 'pixelated-origin-lock' ), __( 'Feature', 'pixelated-origin-lock' ) ), $heads, array( __( 'What it means', 'pixelated-origin-lock' ) ) );
				foreach ( $summary['rules'] as $row ) {
					$out[] = array_merge( array( $row['key'], BlockExplainer::source_name( $row['source'] ) ), $counts( $row ), array( RuleContext::of( $row['key'], $row['source'] )['text'] ) );
				}
				break;
		}
		return $out;
	}

	/**
	 * "Latest", one row per request (the page folds repeats together).
	 *
	 * @param array<int, array<string, mixed>> $stopped Blocked and challenged events.
	 * @param EventFilter                      $filter  Filters.
	 * @return array<int, array<int, int|float|string>>
	 */
	private static function latest_rows( array $stopped, EventFilter $filter ): array {
		usort( $stopped, static fn( $a, $b ) => (int) $b['time'] <=> (int) $a['time'] );
		$kinds = BlockExplainer::kinds();
		$out   = array(
			array(
				/* translators: %s: time zone */
				sprintf( __( 'Time (%s)', 'pixelated-origin-lock' ), wp_timezone_string() ),
				__( 'What happened', 'pixelated-origin-lock' ),
				__( 'Method', 'pixelated-origin-lock' ),
				__( 'Path', 'pixelated-origin-lock' ),
				__( 'Country', 'pixelated-origin-lock' ),
				__( 'Kind', 'pixelated-origin-lock' ),
				__( 'Feature', 'pixelated-origin-lock' ),
				__( 'Rule', 'pixelated-origin-lock' ),
				__( 'Ray ID™', 'pixelated-origin-lock' ),
				__( 'Network', 'pixelated-origin-lock' ),
				__( 'User agent', 'pixelated-origin-lock' ),
			),
		);
		$ips   = Activity::shows_ips();
		if ( $ips ) {
			$out[0][] = __( 'IP address', 'pixelated-origin-lock' );
		}
		foreach ( $stopped as $event ) {
			if ( ! $filter->matches( $event ) ) {
				continue;
			}
			$line = array(
				(string) wp_date( 'Y-m-d H:i:s', (int) $event['time'] ),
				BlockExplainer::action_text( (string) $event['action'] ),
				(string) $event['method'],
				(string) $event['path'],
				Activity::country_name( (string) $event['country'] ),
				$kinds[ BlockExplainer::kind( (string) $event['path'], (string) $event['rule'] ) ]['label'],
				BlockExplainer::source_name( (string) $event['source'] ),
				(string) $event['rule'],
				(string) $event['ray'],
				(string) ( $event['network'] ?? '' ),
				(string) ( $event['agent'] ?? '' ),
			);
			if ( $ips ) {
				$line[] = (string) ( $event['ip'] ?? '' );
			}
			$out[] = $line;
		}
		return $out;
	}

	/**
	 * Log entries that match the filters, every page of them, read in
	 * batches so a long log does not have to fit in memory.
	 *
	 * @param array<string, mixed> $filter Logger::query() filters.
	 * @return \Generator<int, array<int, int|string>>
	 */
	public static function log_rows( array $filter ): \Generator {
		yield array(
			__( 'Entry', 'pixelated-origin-lock' ),
			/* translators: %s: time zone */
			sprintf( __( 'Time (%s)', 'pixelated-origin-lock' ), wp_timezone_string() ),
			__( 'Level', 'pixelated-origin-lock' ),
			__( 'Area', 'pixelated-origin-lock' ),
			__( 'Message', 'pixelated-origin-lock' ),
			__( 'Details', 'pixelated-origin-lock' ),
			__( 'IP address', 'pixelated-origin-lock' ),
			__( 'Request', 'pixelated-origin-lock' ),
			__( 'User', 'pixelated-origin-lock' ),
		);
		$channels = Logger::channels();
		$filter  += array(
			'per_page' => 200,
			'before'   => 0,
		);
		do {
			$items = Logger::query( $filter )['items'];
			$more  = count( $items ) === $filter['per_page'];
			foreach ( $items as $item ) {
				$user = $item->user_id ? get_userdata( (int) $item->user_id ) : null;
				yield array(
					(int) $item->id,
					(string) wp_date( 'Y-m-d H:i:s', (int) strtotime( $item->created_at . ' UTC' ) ),
					(string) $item->level,
					(string) ( $channels[ $item->channel ] ?? $item->channel ),
					Logger::shown_message( $item ),
					(string) $item->context,
					(string) $item->ip,
					(string) $item->request_uri,
					$user ? (string) $user->user_login : '',
				);
				$filter['before'] = (int) $item->id;
			}
		} while ( $more );
	}
}
