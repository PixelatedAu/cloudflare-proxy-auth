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
 * never a username. Never stores a name that was tried and is not an account
 * here, and stores an IP address only while the visitor_ips setting is on.
 * The same account, address, country and result within a minute share a row,
 * and FAILED_IPS limits the addresses, so password guessing cannot fill the
 * table.
 */
final class LoginRecord {

	/**
	 * Rows a minute after which failed logins are kept without their address.
	 */
	private const FAILED_IPS = 60;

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
	 * @param string|null $ip      IP address; read from the request when null.
	 */
	public static function add( int $user_id, bool $success, ?string $country = null, ?int $time = null, ?string $ip = null ): void {
		global $wpdb;
		if ( ! Settings::get( 'log_logins' ) ) {
			return;
		}
		$table    = self::table();
		$suppress = $wpdb->suppress_errors( true ); // The table is missing until an upgrade has run; a login must never fail over it.
		$country  = $country ?? self::country( $_SERVER ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput -- Validated in country().
		$minute   = intdiv( $time ?? time(), MINUTE_IN_SECONDS );
		$ip       = Settings::get( 'visitor_ips' ) ? $ip ?? self::ip( $_SERVER ) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput -- Validated in ip().
		// phpcs:disable WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Custom table.
		if ( '' !== $ip && ! $success && (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$table} WHERE minute = %d", $minute ) ) >= self::FAILED_IPS ) {
			$ip = '';
		}
		$wpdb->query( $wpdb->prepare( "INSERT INTO {$table} (minute, user_id, success, country, ip, times) VALUES (%d, %d, %d, %s, %s, 1) ON DUPLICATE KEY UPDATE times = times + 1", $minute, $user_id, $success ? 1 : 0, $country, $ip ) );
		// phpcs:enable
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
		return self::from_cloudflare( $server ) ? $country : '';
	}

	/**
	 * The visitor's IP address: the one Cloudflare gives, on the same terms
	 * as country(), else the address that connected. '' for this server itself.
	 *
	 * @param array<string, mixed> $server $_SERVER.
	 */
	public static function ip( array $server ): string {
		$ip = self::from_cloudflare( $server )
			? (string) ( $server['HTTP_CF_CONNECTING_IP'] ?? '' )
			: Probe::connecting_address( $server, (string) Settings::get( 'peer_var' ) );
		$ip = (string) filter_var( trim( $ip ), FILTER_VALIDATE_IP );
		return '::1' === $ip || str_starts_with( $ip, '127.' ) ? '' : $ip;
	}

	/**
	 * Whether a request demonstrably came from Cloudflare.
	 *
	 * @param array<string, mixed> $server $_SERVER.
	 */
	private static function from_cloudflare( array $server ): bool {
		$header = (string) ( $server[ Probe::header_server_key( (string) Settings::get( 'header_name' ) ) ] ?? '' );
		return IpRanges::contains( Probe::connecting_address( $server, (string) Settings::get( 'peer_var' ) ) )
			|| ( '' !== $header && KeyManager::match( $header ) );
	}

	/**
	 * Recorded logins since a time, newest first.
	 *
	 * @param int       $since   Unix time.
	 * @param int       $limit   Most rows.
	 * @param bool|null $success Only successes or failures.
	 * @return array<int, array{time: int, user_id: int, success: bool, country: string, ip: string, times: int}>
	 */
	public static function rows( int $since = 0, int $limit = 200, ?bool $success = null ): array {
		global $wpdb;
		$table    = self::table();
		$since    = max( $since, self::cutoff() );
		$where    = null === $success ? '' : ( $success ? 'AND success = 1' : 'AND success = 0' );
		$suppress = $wpdb->suppress_errors( true );
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Custom table; $where is one of the strings above.
		$rows = $wpdb->get_results( $wpdb->prepare( "SELECT * FROM {$table} WHERE minute >= %d {$where} ORDER BY minute DESC, user_id, success DESC, ip LIMIT %d", intdiv( $since, MINUTE_IN_SECONDS ), $limit ) );
		$wpdb->suppress_errors( $suppress );
		return array_map(
			static fn( $row ) => array(
				'time'    => (int) $row->minute * MINUTE_IN_SECONDS,
				'user_id' => (int) $row->user_id,
				'success' => (bool) $row->success,
				'country' => (string) $row->country,
				'ip'      => (string) ( $row->ip ?? '' ),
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
	 * Remove the IP addresses, adding up the rows that differ only in them.
	 */
	public static function forget_ips(): void {
		global $wpdb;
		$table    = self::table();
		$suppress = $wpdb->suppress_errors( true );
		// phpcs:disable WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL -- Custom table; values prepared below.
		// Read first: MySQL cannot insert into a temporary table from itself.
		$sums = (array) $wpdb->get_results( "SELECT minute, user_id, success, country, SUM(times) AS added FROM {$table} WHERE ip <> '' GROUP BY minute, user_id, success, country", ARRAY_A );
		$ok   = true;
		foreach ( array_chunk( $sums, 500 ) as $chunk ) {
			$values = array();
			foreach ( $chunk as $row ) {
				$values[] = $wpdb->prepare( "(%d, %d, %d, %s, '', %d)", $row['minute'], $row['user_id'], $row['success'], $row['country'], $row['added'] );
			}
			$ok = false !== $wpdb->query( "INSERT INTO {$table} (minute, user_id, success, country, ip, times) VALUES " . implode( ', ', $values ) . ' ON DUPLICATE KEY UPDATE times = times + VALUES(times)' ) && $ok;
		}
		if ( ! $ok ) {
			Logger::log( Logger::WARNING, Logger::CH_SYSTEM, 'Some logins could not be kept when their IP addresses were removed.' );
		}
		// The addresses go either way: that is what was asked for.
		$wpdb->query( "DELETE FROM {$table} WHERE ip <> ''" );
		// phpcs:enable
		$wpdb->suppress_errors( $suppress );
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
