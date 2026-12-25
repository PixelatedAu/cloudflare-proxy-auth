<?php
/**
 * Record of logins to this site.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock;

use Pixelated\OriginLock\Cloudflare\IpRanges;

defined( 'ABSPATH' ) || exit;

/**
 * When an account signed in or failed to, and from which country. These are
 * the logins Cloudflare let through; it lists only those it stopped, and
 * never a username. Never stores an IP address, or a name that was tried
 * and is not an account here. The same account, country and result within a
 * minute share a row, so password guessing cannot fill the table.
 */
final class LoginRecord {

	/**
	 * Full table name.
	 */
	public static function table(): string {
		global $wpdb;
		return $wpdb->prefix . 'pxol_logins';
	}

	/**
	 * Listen for logins.
	 */
	public static function register(): void {
		add_action( 'wp_login', array( self::class, 'succeeded' ), 10, 2 );
		add_action( 'wp_login_failed', array( self::class, 'failed' ) );
		add_action( 'deleted_user', array( self::class, 'forget_user' ) );
	}

	/**
	 * Someone signed in.
	 *
	 * @param mixed $name Username.
	 * @param mixed $user Account; some plugins leave it out.
	 */
	public static function succeeded( $name, $user = null ): void {
		$user = $user instanceof \WP_User ? $user : get_user_by( 'login', (string) $name );
		if ( $user ) {
			self::add( (int) $user->ID, true );
		}
	}

	/**
	 * A login failed. Only names (or email addresses) of real accounts count.
	 *
	 * @param mixed $name What was typed as the username.
	 */
	public static function failed( $name ): void {
		$name = is_string( $name ) ? trim( $name ) : '';
		$user = '' !== $name ? get_user_by( 'login', $name ) : false;
		$user = ! $user && is_email( $name ) ? get_user_by( 'email', $name ) : $user;
		if ( $user ) {
			self::add( (int) $user->ID, false );
		}
	}

	/**
	 * Add a login to this minute's row.
	 *
	 * @param int         $user_id Account.
	 * @param bool        $success Whether it worked.
	 * @param string|null $country Country code; read from the request when null.
	 * @param int|null    $time    Unix time (tests).
	 */
	public static function add( int $user_id, bool $success, ?string $country = null, ?int $time = null ): void {
		global $wpdb;
		if ( ! Settings::get( 'log_logins' ) ) {
			return;
		}
		$table    = self::table();
		$suppress = $wpdb->suppress_errors( true ); // The table is missing until an upgrade has run; a login must never fail over it.
		$country  = $country ?? self::country( $_SERVER ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput -- Validated in country().
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Custom table.
		$wpdb->query( $wpdb->prepare( "INSERT INTO {$table} (minute, user_id, success, country, times) VALUES (%d, %d, %d, %s, 1) ON DUPLICATE KEY UPDATE times = times + 1", intdiv( $time ?? time(), MINUTE_IN_SECONDS ), $user_id, $success ? 1 : 0, $country ) );
		$wpdb->suppress_errors( $suppress );
	}

	/**
	 * The country Cloudflare says a request came from, or '' when it does not
	 * say. Anyone can send the header, so it counts only on a request that
	 * demonstrably came from Cloudflare: from its addresses, or with the key.
	 *
	 * @param array<string, mixed> $server $_SERVER.
	 */
	public static function country( array $server ): string {
		$country = strtoupper( (string) ( $server['HTTP_CF_IPCOUNTRY'] ?? '' ) );
		if ( ! preg_match( '/^[A-Z][A-Z0-9]$/', $country ) || 'XX' === $country ) {
			return '';
		}
		$header = (string) ( $server[ Probe::header_server_key( (string) Settings::get( 'header_name' ) ) ] ?? '' );
		$proven = IpRanges::contains( Probe::connecting_address( $server, (string) Settings::get( 'peer_var' ) ) )
			|| ( '' !== $header && KeyManager::match( $header ) );
		return $proven ? $country : '';
	}

	/**
	 * Recorded logins since a time, newest first.
	 *
	 * @param int       $since   Unix time.
	 * @param int       $limit   Most rows.
	 * @param bool|null $success Only successes or failures.
	 * @return array<int, array{time: int, user_id: int, success: bool, country: string, times: int}>
	 */
	public static function rows( int $since = 0, int $limit = 200, ?bool $success = null ): array {
		global $wpdb;
		$table    = self::table();
		$since    = max( $since, self::cutoff() );
		$where    = null === $success ? '' : ( $success ? 'AND success = 1' : 'AND success = 0' );
		$suppress = $wpdb->suppress_errors( true );
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Custom table; $where is one of the strings above.
		$rows = $wpdb->get_results( $wpdb->prepare( "SELECT * FROM {$table} WHERE minute >= %d {$where} ORDER BY minute DESC, user_id, success DESC LIMIT %d", intdiv( $since, MINUTE_IN_SECONDS ), $limit ) );
		$wpdb->suppress_errors( $suppress );
		return array_map(
			static fn( $row ) => array(
				'time'    => (int) $row->minute * MINUTE_IN_SECONDS,
				'user_id' => (int) $row->user_id,
				'success' => (bool) $row->success,
				'country' => (string) $row->country,
				'times'   => (int) $row->times,
			),
			(array) $rows
		);
	}

	/**
	 * Countries people who run the site (who can write posts) signed in from.
	 *
	 * @return string[]
	 */
	public static function staff_countries(): array {
		global $wpdb;
		$table    = self::table();
		$suppress = $wpdb->suppress_errors( true );
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Custom table.
		$rows = $wpdb->get_results( $wpdb->prepare( "SELECT DISTINCT user_id, country FROM {$table} WHERE success = 1 AND country <> '' AND minute >= %d LIMIT 500", intdiv( self::cutoff(), MINUTE_IN_SECONDS ) ) );
		$wpdb->suppress_errors( $suppress );
		$staff = array_filter( (array) $rows, static fn( $row ) => user_can( (int) $row->user_id, 'edit_posts' ) );
		return array_values( array_unique( array_map( static fn( $row ) => (string) $row->country, $staff ) ) );
	}

	/**
	 * Delete rows older than the login_days setting.
	 */
	public static function purge(): void {
		global $wpdb;
		$table = self::table();
		$wpdb->query( $wpdb->prepare( "DELETE FROM {$table} WHERE minute < %d", intdiv( self::cutoff(), MINUTE_IN_SECONDS ) ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Custom table.
	}

	/**
	 * Delete the whole record (when it is turned off).
	 */
	public static function clear(): void {
		global $wpdb;
		$table = self::table();
		$wpdb->query( "DELETE FROM {$table}" ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Custom table.
	}

	/**
	 * Delete an account's rows with the account.
	 *
	 * @param mixed $user_id Account.
	 */
	public static function forget_user( $user_id ): void {
		global $wpdb;
		$suppress = $wpdb->suppress_errors( true );
		$wpdb->delete( self::table(), array( 'user_id' => (int) $user_id ), array( '%d' ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- Custom table.
		$wpdb->suppress_errors( $suppress );
	}

	/**
	 * Oldest time to keep.
	 */
	private static function cutoff(): int {
		return time() - (int) Settings::get( 'login_days' ) * DAY_IN_SECONDS;
	}
}
