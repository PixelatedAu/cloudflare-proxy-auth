<?php
/**
 * Database-backed activity log.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock;

/**
 * Writes log entries to the plugin's own table and purges old ones.
 */
final class Logger {

	public const DEBUG    = 'debug';
	public const INFO     = 'info';
	public const NOTICE   = 'notice';
	public const WARNING  = 'warning';
	public const ERROR    = 'error';
	public const CRITICAL = 'critical';

	public const CH_ENFORCEMENT = 'enforcement';
	public const CH_HTACCESS    = 'htaccess';
	public const CH_CLOUDFLARE  = 'cloudflare';
	public const CH_IP_RANGES   = 'ip_ranges';
	public const CH_KEYS        = 'keys';
	public const CH_SETUP       = 'setup';
	public const CH_DETECTION   = 'detection';
	public const CH_ACCESS      = 'access';
	public const CH_SYSTEM      = 'system';

	/**
	 * Blocked requests a minute that may start a new log entry. Beyond it,
	 * only repeats of entries already written that minute are added (to their
	 * count); the counts table still counts every one.
	 */
	public const BLOCKED_PER_MINUTE = 120;

	/**
	 * Severity order, lowest first.
	 *
	 * @return string[]
	 */
	public static function levels(): array {
		return array( self::DEBUG, self::INFO, self::NOTICE, self::WARNING, self::ERROR, self::CRITICAL );
	}

	/**
	 * Channel labels for the log viewer.
	 *
	 * @return array<string, string>
	 */
	public static function channels(): array {
		return array(
			self::CH_ENFORCEMENT => __( 'Blocking', 'pixelated-origin-lock' ),
			self::CH_HTACCESS    => __( '.htaccess', 'pixelated-origin-lock' ),
			self::CH_CLOUDFLARE  => __( 'Cloudflare® API', 'pixelated-origin-lock' ),
			self::CH_IP_RANGES   => __( 'Cloudflare® IP list', 'pixelated-origin-lock' ),
			self::CH_KEYS        => __( 'Keys', 'pixelated-origin-lock' ),
			self::CH_SETUP       => __( 'Setup', 'pixelated-origin-lock' ),
			self::CH_DETECTION   => __( 'Detection', 'pixelated-origin-lock' ),
			self::CH_ACCESS      => __( 'Plugin access', 'pixelated-origin-lock' ),
			self::CH_SYSTEM      => __( 'System', 'pixelated-origin-lock' ),
		);
	}

	/**
	 * The log table name.
	 */
	public static function table(): string {
		global $wpdb;
		return $wpdb->prefix . 'pxol_log';
	}

	/**
	 * Write a log entry if its level meets the configured threshold.
	 *
	 * @param string               $level   One of the level constants.
	 * @param string               $channel One of the channel constants.
	 * @param string               $message Human-readable message.
	 * @param array<string, mixed> $context Extra structured data (never secrets).
	 * @return int The new entry's ID, or 0 if it was not written.
	 */
	public static function log( string $level, string $channel, string $message, array $context = array() ): int {
		if ( ! self::meets_threshold( $level ) ) {
			return 0;
		}
		global $wpdb;

		$row = self::row( $level, $channel, $message, $context );

		$suppress = $wpdb->suppress_errors( true );
		$ok       = $wpdb->insert( self::table(), $row ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery -- Custom log table.
		$wpdb->suppress_errors( $suppress );

		if ( false === $ok ) {
			// The table may be missing (e.g. a failed install). Never let logging break the site.
			error_log( sprintf( '[Pixelated Origin Lock] %s/%s: %s', $level, $channel, $message ) ); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log -- Fallback when the log table is unavailable.
			return 0;
		}
		return (int) $wpdb->insert_id;
	}

	/**
	 * A log row's columns.
	 *
	 * @param string               $level   Level.
	 * @param string               $channel Channel.
	 * @param string               $message Message.
	 * @param array<string, mixed> $context Context.
	 * @return array<string, string|int>
	 */
	private static function row( string $level, string $channel, string $message, array $context ): array {
		return array(
			'created_at'  => gmdate( 'Y-m-d H:i:s' ),
			'level'       => $level,
			'channel'     => substr( $channel, 0, 32 ),
			'message'     => $message,
			'context'     => self::encode_context( $context ),
			'user_id'     => function_exists( 'get_current_user_id' ) ? get_current_user_id() : 0,
			'ip'          => substr( (string) wp_unslash( $_SERVER['REMOTE_ADDR'] ?? '' ), 0, 45 ), // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Stored as-is for diagnosis; escaped on output.
			'request_uri' => substr( (string) wp_unslash( $_SERVER['REQUEST_URI'] ?? '' ), 0, 255 ), // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Stored as-is for diagnosis; escaped on output.
		);
	}

	/**
	 * Log an unexpected exception with full diagnostic detail.
	 *
	 * @param \Throwable           $e       The exception.
	 * @param string               $channel Channel.
	 * @param array<string, mixed> $context Extra data.
	 * @return int The log entry ID (shown to the user as a reference).
	 */
	public static function exception( \Throwable $e, string $channel = self::CH_SYSTEM, array $context = array() ): int {
		$context = array_merge(
			$context,
			array(
				'exception' => get_class( $e ),
				'error'     => $e->getMessage(),
				'code'      => $e->getCode(),
				'file'      => self::relative_path( $e->getFile() ),
				'line'      => $e->getLine(),
				'trace'     => array_slice( explode( "\n", $e->getTraceAsString() ), 0, 15 ),
				'php'       => PHP_VERSION,
				'wp'        => get_bloginfo( 'version' ),
				'plugin'    => VERSION,
			)
		);
		$id      = self::log( self::ERROR, $channel, sprintf( 'Unexpected error: %s', $e->getMessage() ), $context );

		/**
		 * Fires when an unexpected error is logged. A future release uses this
		 * to offer (opt-in) error reporting.
		 *
		 * @param int        $id Log entry ID.
		 * @param \Throwable $e  The exception.
		 */
		do_action( 'pxol_unexpected_error', $id, $e );
		return $id;
	}

	/**
	 * The blocked-request counts table: one row a minute.
	 */
	public static function counts_table(): string {
		global $wpdb;
		return $wpdb->prefix . 'pxol_counts';
	}

	/**
	 * Count a blocked request and log it, cheaply enough for a flood.
	 *
	 * Every request adds 1 to this minute's row in the counts table (one
	 * query that also returns the new total), so the charts stay exact. The
	 * same request again within the minute (same message, method and path)
	 * adds 1 to its log entry instead of writing a new one. Past
	 * BLOCKED_PER_MINUTE requests in a minute, only such repeats are added.
	 *
	 * @param string               $message Message.
	 * @param array<string, mixed> $context Context.
	 * @param bool                 $write   Whether to write the log entry (the "Log blocked requests" setting); it is counted either way.
	 */
	public static function blocked( string $message, array $context, bool $write = true ): void {
		global $wpdb;
		$minute = intdiv( time(), MINUTE_IN_SECONDS );
		$counts = self::counts_table();

		$suppress = $wpdb->suppress_errors( true );
		// LAST_INSERT_ID(expr) hands back the new total; a new row (total 1) reports 0.
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Custom table; one atomic query per blocked request.
		$ok = $wpdb->query( $wpdb->prepare( "INSERT INTO {$counts} (minute, blocked) VALUES (%d, 1) ON DUPLICATE KEY UPDATE blocked = LAST_INSERT_ID(blocked + 1)", $minute ) );
		$wpdb->suppress_errors( $suppress );
		if ( false === $ok ) {
			// The counts table is missing (an upgrade not yet run): fall back to the per-minute transient.
			self::blocked_fallback( $message, $context, $write );
			return;
		}
		$count = max( 1, (int) $wpdb->insert_id );

		if ( ! $write || ! self::meets_threshold( self::NOTICE ) ) {
			return;
		}
		$fold  = md5( $minute . "\n" . $message . "\n" . ( $context['method'] ?? '' ) . "\n" . substr( (string) wp_unslash( $_SERVER['REQUEST_URI'] ?? '' ), 0, 255 ) ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Hashed only.
		$table = self::table();

		$suppress = $wpdb->suppress_errors( true );
		if ( $count <= self::BLOCKED_PER_MINUTE ) {
			$row = self::row( self::NOTICE, self::CH_ENFORCEMENT, $message, $context );
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Custom table.
			$ok = $wpdb->query( $wpdb->prepare( "INSERT INTO {$table} (created_at, level, channel, message, context, user_id, ip, request_uri, fold) VALUES (%s, %s, %s, %s, %s, %d, %s, %s, %s) ON DUPLICATE KEY UPDATE repeats = repeats + 1", $row['created_at'], $row['level'], $row['channel'], $row['message'], $row['context'], $row['user_id'], $row['ip'], $row['request_uri'], $fold ) );
		} else {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Custom table.
			$ok = $wpdb->query( $wpdb->prepare( "UPDATE {$table} SET repeats = repeats + 1 WHERE fold = %s", $fold ) );
		}
		$wpdb->suppress_errors( $suppress );
		if ( false === $ok ) {
			self::log( self::NOTICE, self::CH_ENFORCEMENT, $message, $context );
		}

		if ( self::BLOCKED_PER_MINUTE + 1 === $count ) {
			self::log(
				self::WARNING,
				self::CH_ENFORCEMENT,
				sprintf( 'More than %d requests were blocked this minute. Every one is counted in the charts; for the rest of the minute, only repeats of entries already listed are added to the log.', self::BLOCKED_PER_MINUTE )
			);
		}
	}

	/**
	 * Before the counts table exists: at most BLOCKED_PER_MINUTE entries a minute.
	 *
	 * @param string               $message Message.
	 * @param array<string, mixed> $context Context.
	 * @param bool                 $write   Whether to write the entry.
	 */
	private static function blocked_fallback( string $message, array $context, bool $write ): void {
		$bucket = 'pxol_blk_' . gmdate( 'YmdHi' );
		$count  = (int) get_transient( $bucket );
		set_transient( $bucket, $count + 1, 2 * MINUTE_IN_SECONDS );
		if ( $write && $count < self::BLOCKED_PER_MINUTE ) {
			self::log( self::NOTICE, self::CH_ENFORCEMENT, $message, $context );
		}
	}

	/**
	 * An entry's message as shown, with how often it repeated within its minute.
	 *
	 * @param object $row Log row.
	 */
	public static function shown_message( object $row ): string {
		$repeats = (int) ( $row->repeats ?? 1 );
		if ( $repeats < 2 ) {
			return (string) $row->message;
		}
		/* translators: 1: log message, 2: number of times */
		return sprintf( __( '%1$s (%2$s times that minute)', 'pixelated-origin-lock' ), (string) $row->message, number_format_i18n( $repeats ) );
	}

	/**
	 * Blocked requests (counted, logged or not) since a time.
	 *
	 * @param int $since Unix time.
	 */
	public static function blocked_since( int $since ): int {
		global $wpdb;
		$counts = self::counts_table();
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Custom table.
		return (int) $wpdb->get_var( $wpdb->prepare( "SELECT SUM(blocked) FROM {$counts} WHERE minute >= %d", intdiv( $since, MINUTE_IN_SECONDS ) ) );
	}

	/**
	 * Blocked requests per hour since a time, for charts.
	 *
	 * @param int $since Unix time.
	 * @return array<int, int> Hour start (Unix time) => requests.
	 */
	public static function blocked_hourly( int $since ): array {
		global $wpdb;
		$counts = self::counts_table();
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Custom table.
		$rows  = $wpdb->get_results( $wpdb->prepare( "SELECT FLOOR(minute / 60) AS hour, SUM(blocked) AS requests FROM {$counts} WHERE minute >= %d GROUP BY hour", intdiv( $since, MINUTE_IN_SECONDS ) ) );
		$hours = array();
		foreach ( (array) $rows as $row ) {
			$hours[ (int) $row->hour * HOUR_IN_SECONDS ] = (int) $row->requests;
		}
		return $hours;
	}

	/**
	 * Whether a level is at or above the configured threshold.
	 *
	 * @param string $level Level.
	 */
	public static function meets_threshold( string $level ): bool {
		$levels    = self::levels();
		$threshold = array_search( Settings::get( 'log_level' ), $levels, true );
		$position  = array_search( $level, $levels, true );
		if ( false === $position ) {
			return false;
		}
		return false === $threshold || $position >= $threshold;
	}

	/**
	 * Delete entries older than the retention period.
	 *
	 * @param int|null $days Retention in days; defaults to the setting.
	 * @return int Rows deleted.
	 */
	public static function purge( ?int $days = null ): int {
		global $wpdb;
		$days   = $days ?? (int) Settings::get( 'log_retention_days' );
		$cutoff = gmdate( 'Y-m-d H:i:s', time() - max( 1, $days ) * DAY_IN_SECONDS );
		$table  = self::table();

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Custom table; name is not user input.
		$deleted = $wpdb->query( $wpdb->prepare( "DELETE FROM {$table} WHERE created_at < %s", $cutoff ) );
		$counts  = self::counts_table();
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Custom table; name is not user input.
		$wpdb->query( $wpdb->prepare( "DELETE FROM {$counts} WHERE minute < %d", intdiv( time() - max( 1, $days ) * DAY_IN_SECONDS, MINUTE_IN_SECONDS ) ) );
		return (int) $deleted;
	}

	/**
	 * Delete every entry.
	 */
	public static function clear(): void {
		global $wpdb;
		$table = self::table();
		$wpdb->query( "TRUNCATE TABLE {$table}" ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.DirectDatabaseQuery.SchemaChange, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Custom table.
	}

	/**
	 * Query entries for the log viewer.
	 *
	 * @param array<string, mixed> $args level, channel, search, per_page, page.
	 * @return array{items: array<int, object>, total: int}
	 */
	public static function query( array $args ): array {
		global $wpdb;
		$table  = self::table();
		$where  = array( '1=1' );
		$params = array();

		if ( ! empty( $args['level'] ) && in_array( $args['level'], self::levels(), true ) ) {
			$where[]  = 'level = %s';
			$params[] = $args['level'];
		}
		if ( ! empty( $args['channel'] ) && array_key_exists( $args['channel'], self::channels() ) ) {
			$where[]  = 'channel = %s';
			$params[] = $args['channel'];
		}
		if ( ! empty( $args['search'] ) ) {
			$like     = '%' . $wpdb->esc_like( (string) $args['search'] ) . '%';
			$where[]  = '(message LIKE %s OR context LIKE %s OR ip LIKE %s OR request_uri LIKE %s)';
			$params[] = $like;
			$params[] = $like;
			$params[] = $like;
			$params[] = $like;
		}
		if ( ! empty( $args['before'] ) ) {
			$where[]  = 'id < %d';
			$params[] = (int) $args['before'];
		}
		$per_page = max( 1, min( 200, (int) ( $args['per_page'] ?? 50 ) ) );
		$page     = max( 1, (int) ( $args['page'] ?? 1 ) );
		$offset   = ( $page - 1 ) * $per_page;
		$sql_cond = implode( ' AND ', $where );

		// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQL.NotPrepared, WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare -- Custom table; conditions are built from fixed fragments with placeholders.
		$count_sql = "SELECT COUNT(*) FROM {$table} WHERE {$sql_cond}";
		$total     = (int) ( $params ? $wpdb->get_var( $wpdb->prepare( $count_sql, $params ) ) : $wpdb->get_var( $count_sql ) );
		$items_sql = "SELECT * FROM {$table} WHERE {$sql_cond} ORDER BY id DESC LIMIT %d OFFSET %d";
		$items     = $wpdb->get_results( $wpdb->prepare( $items_sql, array_merge( $params, array( $per_page, $offset ) ) ) );
		// phpcs:enable

		return array(
			'items' => is_array( $items ) ? $items : array(),
			'total' => $total,
		);
	}

	/**
	 * Encode context as JSON, dropping anything that looks like a secret.
	 *
	 * @param array<string, mixed> $context Context.
	 */
	private static function encode_context( array $context ): string {
		if ( ! $context ) {
			return '';
		}
		array_walk_recursive(
			$context,
			static function ( &$value, $key ) {
				if ( is_string( $key ) && preg_match( '/(token|secret|password|key_value|^key$)/i', $key ) ) {
					$value = '[redacted]';
				}
			}
		);
		$json = wp_json_encode( $context, JSON_UNESCAPED_SLASHES | JSON_PARTIAL_OUTPUT_ON_ERROR );
		return false === $json ? '' : $json;
	}

	/**
	 * Strip ABSPATH from a file path.
	 *
	 * @param string $path Path.
	 */
	private static function relative_path( string $path ): string {
		return defined( 'ABSPATH' ) ? str_replace( ABSPATH, '', $path ) : $path;
	}
}
