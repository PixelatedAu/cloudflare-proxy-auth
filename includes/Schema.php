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

	public const VERSION = 1;

	/**
	 * Create or upgrade the table if the stored version is behind.
	 */
	public static function maybe_upgrade(): void {
		if ( (int) Store::get( 'pxol_db_version', 0 ) >= self::VERSION ) {
			return;
		}
		self::install();
	}

	/**
	 * Create the log table with dbDelta.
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
				PRIMARY KEY  (id),
				KEY created_at (created_at),
				KEY level (level),
				KEY channel (channel)
			) {$charset};"
		);

		Store::set( 'pxol_db_version', self::VERSION, true );
	}

	/**
	 * Drop the table (uninstall only).
	 */
	public static function drop(): void {
		global $wpdb;
		$table = Logger::table();
		$wpdb->query( "DROP TABLE IF EXISTS {$table}" ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.DirectDatabaseQuery.SchemaChange, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Uninstall of the plugin's own table.
	}
}
