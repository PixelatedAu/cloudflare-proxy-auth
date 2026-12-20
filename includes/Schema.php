<?php
/**
 * Database schema.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock;

use Pixelated\OriginLock\Support\Store;

/**
 * Creates and upgrades the plugin's database table.
 */
final class Schema {

	public const VERSION = 2;

	/**
	 * Create or upgrade the table if the stored version is behind.
	 */
	public static function maybe_upgrade(): void {
		$from = (int) Store::get( 'pxol_db_version', 0 );
		if ( $from >= self::VERSION ) {
			return;
		}
		self::install();
		if ( 1 === $from ) {
			self::backfill_counts();
		}
	}

	/**
	 * Create the log and counts tables with dbDelta.
	 *
	 * Log entries carry a fold key (unique while set, NULL for everything
	 * but blocked requests) and a repeat count; the counts table holds blocked
	 * requests per minute (minutes since 1970, UTC).
	 */
	public static function install(): void {
		global $wpdb;
		require_once ABSPATH . 'wp-admin/includes/upgrade.php';

		$table   = Logger::table();
		$charset = $wpdb->get_charset_collate();

		dbDelta(
			"CREATE TABLE {$table} (
				id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
				created_at datetime NOT NULL,
				level varchar(16) NOT NULL,
				channel varchar(32) NOT NULL,
				message text NOT NULL,
				context longtext NULL,
				user_id bigint(20) unsigned NOT NULL DEFAULT 0,
				ip varchar(45) NOT NULL DEFAULT '',
				request_uri varchar(255) NOT NULL DEFAULT '',
				repeats int(10) unsigned NOT NULL DEFAULT 1,
				fold char(32) NULL,
				PRIMARY KEY  (id),
				UNIQUE KEY fold (fold),
				KEY created_at (created_at),
				KEY level (level),
				KEY channel (channel)
			) {$charset};"
		);
		$counts = Logger::counts_table();
		dbDelta(
			"CREATE TABLE {$counts} (
				minute int(10) unsigned NOT NULL,
				blocked int(10) unsigned NOT NULL DEFAULT 0,
				PRIMARY KEY  (minute)
			) {$charset};"
		);

		Store::set( 'pxol_db_version', self::VERSION, true );
	}

	/**
	 * Count the blocked requests already in the log (before 0.8.6 the charts
	 * counted log entries), so the charts keep their history.
	 */
	private static function backfill_counts(): void {
		global $wpdb;
		$table  = Logger::table();
		$counts = Logger::counts_table();
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- The plugin's own tables; no user input.
		$wpdb->query( $wpdb->prepare( "INSERT IGNORE INTO {$counts} (minute, blocked) SELECT TIMESTAMPDIFF(MINUTE, '1970-01-01 00:00:00', created_at) AS m, COUNT(*) FROM {$table} WHERE channel = %s AND level = %s GROUP BY m", Logger::CH_ENFORCEMENT, Logger::NOTICE ) );
	}

	/**
	 * Drop the tables (uninstall only).
	 */
	public static function drop(): void {
		global $wpdb;
		$table = Logger::table();
		$wpdb->query( "DROP TABLE IF EXISTS {$table}" ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.DirectDatabaseQuery.SchemaChange, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Uninstall of the plugin's own table.
		$counts = Logger::counts_table();
		$wpdb->query( "DROP TABLE IF EXISTS {$counts}" ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.DirectDatabaseQuery.SchemaChange, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Uninstall of the plugin's own table.
	}
}
