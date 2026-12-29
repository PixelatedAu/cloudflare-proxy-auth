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
 * Creates and upgrades the plugin's database tables.
 */
final class Schema {

	public const VERSION = 4;

	/**
	 * Create or upgrade the table if the stored version is behind.
	 */
	public static function maybe_upgrade(): void {
		$from = (int) Store::get( 'pxol_db_version', 0 );
		if ( $from >= self::VERSION ) {
			return;
		}
		if ( 3 === $from ) {
			self::add_login_ips(); // dbDelta cannot change a primary key.
		}
		self::install();
		if ( 1 === $from ) {
			self::backfill_counts();
		}
	}

	/**
	 * Create the tables with dbDelta.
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

		// Cloudflare events kept for "Latest" (EventHistory).
		$events = Cloudflare\EventHistory::table();
		dbDelta(
			"CREATE TABLE {$events} (
				event_key char(32) NOT NULL,
				time int(10) unsigned NOT NULL,
				data text NOT NULL,
				PRIMARY KEY  (event_key),
				KEY time (time)
			) {$charset};"
		);
		// Logins by minute, account, result, country and IP address (LoginRecord).
		$logins = LoginRecord::table();
		dbDelta(
			"CREATE TABLE {$logins} (
				minute int(10) unsigned NOT NULL,
				user_id bigint(20) unsigned NOT NULL,
				success tinyint(1) unsigned NOT NULL,
				country char(2) NOT NULL DEFAULT '',
				ip varchar(45) NOT NULL DEFAULT '',
				times int(10) unsigned NOT NULL DEFAULT 1,
				PRIMARY KEY  (minute, user_id, success, country, ip),
				KEY user_id (user_id)
			) {$charset};"
		);

		Store::set( 'pxol_db_version', self::VERSION, true );
	}

	/**
	 * Give the login record of 0.9.6 a column for the IP address, which is
	 * part of what makes a row.
	 */
	private static function add_login_ips(): void {
		global $wpdb;
		$table    = LoginRecord::table();
		$suppress = $wpdb->suppress_errors( true ); // Two requests can get here at once; the second changes nothing.
		$wpdb->query( "ALTER TABLE {$table} ADD COLUMN ip varchar(45) NOT NULL DEFAULT '' AFTER country, DROP PRIMARY KEY, ADD PRIMARY KEY (minute, user_id, success, country, ip)" ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- The plugin's own table; no user input.
		$wpdb->suppress_errors( $suppress );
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
		foreach ( array( Logger::table(), Logger::counts_table(), Cloudflare\EventHistory::table(), LoginRecord::table() ) as $table ) {
			$wpdb->query( "DROP TABLE IF EXISTS {$table}" ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.DirectDatabaseQuery.SchemaChange, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Uninstall of the plugin's own tables.
		}
	}
}
