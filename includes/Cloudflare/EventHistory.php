<?php
/**
 * Cloudflare events kept for the "Latest" list.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock\Cloudflare;

use Pixelated\OriginLock\Settings;

defined( 'ABSPATH' ) || exit;

/**
 * The events each refresh reads, added up in a table for as long as the
 * activity_days setting says. Cloudflare answers with the newest 500 of the
 * last 7 days, so this is the only place older ones are kept. Rows are
 * Activity::event() values: no query strings, and IP addresses only while
 * the visitor_ips setting is on. They belong
 * to one zone, like the snapshot, and go with it.
 */
final class EventHistory {

	/**
	 * Most events kept, so an attack cannot fill the database or make the
	 * page slow; the oldest go first.
	 */
	public const LIMIT = 1500;

	/**
	 * Full table name.
	 */
	public static function table(): string {
		global $wpdb;
		return $wpdb->prefix . 'pxol_events';
	}

	/**
	 * Add events not stored yet, then drop what is too old or too much.
	 *
	 * @param array<int, array<string, mixed>> $events Activity::event() values.
	 */
	public static function add( array $events ): void {
		global $wpdb;
		$table    = self::table();
		$suppress = $wpdb->suppress_errors( true ); // The table is missing until an upgrade has run.
		foreach ( array_chunk( $events, 100 ) as $chunk ) {
			$values = array();
			foreach ( $chunk as $event ) {
				// One request can have several events, one per rule that matched.
				$key    = md5( implode( "\n", array( $event['ray'], $event['source'], $event['action'], $event['rule'] ) ) );
				$values = array_merge( $values, array( $key, (int) $event['time'], (string) wp_json_encode( $event ) ) );
			}
			$rows = implode( ', ', array_fill( 0, count( $chunk ), '(%s, %d, %s)' ) );
			// An event kept before IP addresses were turned on gains its address.
			$known = array_filter( array_column( $chunk, 'ip' ) ) ? 'ON DUPLICATE KEY UPDATE data = VALUES(data)' : '';
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL, WordPress.DB.PreparedSQLPlaceholders -- Custom table; $rows holds only placeholders and $known is one of the strings above.
			$wpdb->query( $wpdb->prepare( "INSERT IGNORE INTO {$table} (event_key, time, data) VALUES {$rows} {$known}", $values ) );
		}
		self::prune();
		$wpdb->suppress_errors( $suppress );
	}

	/**
	 * Drop events older than the setting, and the oldest beyond LIMIT.
	 */
	public static function prune(): void {
		global $wpdb;
		$table    = self::table();
		$suppress = $wpdb->suppress_errors( true );
		// phpcs:disable WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Custom table.
		$newest_dropped = (int) $wpdb->get_var( $wpdb->prepare( "SELECT time FROM {$table} ORDER BY time DESC LIMIT 1 OFFSET %d", self::LIMIT ) );
		$wpdb->query( $wpdb->prepare( "DELETE FROM {$table} WHERE time < %d OR time <= %d", self::cutoff(), $newest_dropped ) );
		// phpcs:enable
		$wpdb->suppress_errors( $suppress );
	}

	/**
	 * Every kept event, newest first.
	 *
	 * @return array<int, array<string, mixed>>
	 */
	public static function all(): array {
		global $wpdb;
		$table    = self::table();
		$suppress = $wpdb->suppress_errors( true );
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Custom table.
		$rows = $wpdb->get_col( $wpdb->prepare( "SELECT data FROM {$table} WHERE time >= %d ORDER BY time DESC, event_key LIMIT %d", self::cutoff(), self::LIMIT ) );
		$wpdb->suppress_errors( $suppress );
		return array_values( array_filter( array_map( static fn( $row ) => json_decode( (string) $row, true ), (array) $rows ), 'is_array' ) );
	}

	/**
	 * Remove the IP addresses from the kept events.
	 */
	public static function forget_ips(): void {
		$events = self::all();
		if ( array_filter( array_column( $events, 'ip' ) ) ) {
			self::clear();
			self::add( array_map( static fn( $event ) => array( 'ip' => '' ) + $event, $events ) );
		}
	}

	/**
	 * Forget every event.
	 */
	public static function clear(): void {
		global $wpdb;
		$table    = self::table();
		$suppress = $wpdb->suppress_errors( true );
		$wpdb->query( "DELETE FROM {$table}" ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Custom table.
		$wpdb->suppress_errors( $suppress );
	}

	/**
	 * Oldest time to keep.
	 */
	private static function cutoff(): int {
		return time() - (int) Settings::get( 'activity_days' ) * DAY_IN_SECONDS;
	}
}
