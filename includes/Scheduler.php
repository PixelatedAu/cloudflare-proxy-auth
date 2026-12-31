<?php
/**
 * Background tasks.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock;

use Pixelated\OriginLock\Cloudflare\ApiClient;
use Pixelated\OriginLock\Cloudflare\IpRanges;
use Pixelated\OriginLock\Errors\OriginLockException;
use Pixelated\OriginLock\Support\Store;

/**
 * One hourly task that runs whatever is due: key rotation and expiry,
 * IP list refresh, log purging and .htaccess drift repair.
 */
final class Scheduler {

	public const HOOK         = 'pxol_hourly';
	public const STATE_OPTION = 'pxol_state';

	/**
	 * Schedule the hourly task if missing.
	 */
	public static function schedule(): void {
		if ( ! wp_next_scheduled( self::HOOK ) ) {
			wp_schedule_event( time() + 60, 'hourly', self::HOOK );
		}
	}

	/**
	 * Remove the hourly task.
	 */
	public static function unschedule(): void {
		wp_clear_scheduled_hook( self::HOOK );
	}

	/**
	 * Run due tasks. Each task is isolated so one failure does not stop the rest.
	 */
	public static function tick(): void {
		foreach ( array( 'expire_keys', 'expire_fix_tokens', 'rotate_key', 'refresh_ips', 'purge_logs', 'expire_htaccess_debug', 'repair_htaccess', 'check_certificate', 'check_security', 'refresh_activity' ) as $task ) {
			try {
				self::$task();
			} catch ( OriginLockException $e ) {
				Logger::log( Logger::WARNING, Logger::CH_SYSTEM, sprintf( 'Scheduled task "%s" failed: %s', $task, $e->getMessage() ), $e->context() );
			} catch ( \Throwable $e ) {
				Logger::exception( $e, Logger::CH_SYSTEM, array( 'task' => $task ) );
			}
		}
	}

	/**
	 * Re-read Cloudflare's security settings and findings once a day.
	 */
	public static function check_security(): void {
		\Pixelated\OriginLock\Cloudflare\SecurityChecks::scheduled_refresh();
	}

	/**
	 * Keep the Cloudflare activity numbers fresh for the dashboard widget.
	 */
	public static function refresh_activity(): void {
		\Pixelated\OriginLock\Cloudflare\Activity::scheduled_refresh();
	}

	/**
	 * Re-check the origin certificate and Cloudflare's SSL/TLS mode once a day.
	 */
	public static function check_certificate(): void {
		$last = \Pixelated\OriginLock\Cloudflare\OriginCertificate::last();
		if ( ! $last || time() - (int) $last['time'] > DAY_IN_SECONDS - HOUR_IN_SECONDS ) {
			\Pixelated\OriginLock\Cloudflare\OriginCertificate::check();
		}
		$mode = \Pixelated\OriginLock\Cloudflare\SslMode::last();
		if ( ! $mode || time() - (int) $mode['time'] > DAY_IN_SECONDS - HOUR_IN_SECONDS ) {
			\Pixelated\OriginLock\Cloudflare\SslMode::check();
		}
	}

	/**
	 * Delete temporary Cloudflare tokens past their time.
	 */
	public static function expire_fix_tokens(): void {
		\Pixelated\OriginLock\Cloudflare\Fixes::purge_tokens();
	}

	/**
	 * Stop accepting the previous key after its grace period.
	 */
	public static function expire_keys(): void {
		KeyManager::expire_previous();
	}

	/**
	 * Rotate the key through the Cloudflare API at the chosen interval, when enabled.
	 *
	 * @throws OriginLockException When rotation fails (after recording it).
	 */
	public static function rotate_key(): void {
		$settings = Settings::all();
		if ( Settings::KEY_SOURCE_API !== $settings['key_source'] || ! $settings['rotate_daily'] || ! Settings::uses_key( (string) $settings['method'] ) ) {
			return;
		}
		$keys = KeyManager::state();
		if ( '' === $keys['current'] || ! ApiClient::has_token() ) {
			return;
		}
		$age      = time() - (int) $keys['rotated_at'];
		$interval = Settings::rotation_seconds();
		// A few minutes' slack, so an hourly task that runs slightly early still rotates.
		if ( $age < $interval - 5 * MINUTE_IN_SECONDS ) {
			return;
		}

		try {
			KeyManager::rotate_via_api();
			Notices::remove( 'cf_rule_sync_failed' );
			Notices::remove( 'rotation_failing' );
			self::set_state( 'rotation_failures', 0 );
			Logger::log( Logger::INFO, Logger::CH_KEYS, 'Scheduled key change completed.', array( 'interval' => Settings::rotation_label() ) );
		} catch ( OriginLockException $e ) {
			$failures = (int) self::state( 'rotation_failures' ) + 1;
			self::set_state( 'rotation_failures', $failures );
			Notices::add( 'cf_rule_sync_failed', $e->context() );
			// Overdue by more than a day: say so on the dashboard.
			if ( $age > $interval + DAY_IN_SECONDS ) {
				Notices::add( 'rotation_failing', array( 'hours' => (int) floor( $age / HOUR_IN_SECONDS ) ) );
			}
			throw $e;
		}
	}

	/**
	 * Refresh Cloudflare's IP list weekly.
	 */
	public static function refresh_ips(): void {
		if ( Settings::get( 'ip_auto_refresh' ) && IpRanges::is_stale() && time() - (int) self::state( 'ip_refresh_attempt' ) > 6 * HOUR_IN_SECONDS ) {
			self::set_state( 'ip_refresh_attempt', time() );
			IpRanges::refresh();
		}
	}

	/**
	 * Purge old log entries once a day.
	 */
	public static function purge_logs(): void {
		if ( time() - (int) self::state( 'last_purge' ) < DAY_IN_SECONDS ) {
			return;
		}
		self::set_state( 'last_purge', time() );
		LoginRecord::purge();
		Cloudflare\EventHistory::prune();
		$deleted = Logger::purge();
		if ( $deleted ) {
			Logger::log( Logger::DEBUG, Logger::CH_SYSTEM, sprintf( 'Deleted %d old log entries.', $deleted ) );
		}
	}

	/**
	 * Turn .htaccess debug mode off once its time is up.
	 */
	public static function expire_htaccess_debug(): void {
		HtaccessDebug::maybe_expire();
	}

	/**
	 * Put the .htaccess block back if something removed or changed it.
	 */
	public static function repair_htaccess(): void {
		$settings = Settings::all();
		if ( Settings::MODE_ENFORCE !== $settings['mode'] || Settings::LAYER_HTACCESS !== $settings['layer'] || Guard::bypassed() || Pause::active() ) {
			return;
		}
		$path     = Htaccess::path();
		$contents = file_exists( $path ) ? (string) file_get_contents( $path ) : ''; // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Local file.
		$expected = Configurator::block( $settings );
		if ( Htaccess::contains_rules( $contents, $expected ) ) {
			self::note_reformatting( Htaccess::reformatted( $contents, $expected ) );
			Configurator::check_conflicts();
			return;
		}
		$what = Htaccess::has_block( $contents ) ? 'changed' : 'missing';
		Logger::log(
			Logger::WARNING,
			Logger::CH_HTACCESS,
			'missing' === $what
				? 'The Origin Lock rules were missing from .htaccess; restoring them.'
				: 'The Origin Lock rules in .htaccess were changed by something else; restoring them.',
			array( 'file' => $path )
		);
		Configurator::refresh_htaccess();

		$after    = file_exists( $path ) ? (string) file_get_contents( $path ) : ''; // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Local file.
		$restored = Htaccess::contains_rules( $after, $expected );
		if ( $restored ) {
			Notices::add(
				'htaccess_repaired',
				array(
					'file' => $path,
					'time' => wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ) ),
				)
			);
		}
		Notifier::htaccess_repaired( $what, $restored, $path, $contents );
	}

	/**
	 * Something else saved .htaccess and changed the layout of our rules, not
	 * the rules: leave the file alone, and log it once until it is as written again.
	 *
	 * @param bool $reformatted Whether the layout differs.
	 */
	private static function note_reformatting( bool $reformatted ): void {
		if ( (bool) self::state( 'htaccess_reformatted' ) === $reformatted ) {
			return;
		}
		self::set_state( 'htaccess_reformatted', $reformatted );
		if ( $reformatted ) {
			Logger::log( Logger::INFO, Logger::CH_HTACCESS, 'Another plugin or tool saved .htaccess and changed the spacing of the Origin Lock rules. The rules themselves are the same and still work, so they were left alone.' );
		}
	}

	/**
	 * Read a state value.
	 *
	 * @param string $key Key.
	 * @return mixed
	 */
	public static function state( string $key ) {
		$state = Store::get( self::STATE_OPTION, array() );
		return is_array( $state ) ? ( $state[ $key ] ?? null ) : null;
	}

	/**
	 * Write a state value.
	 *
	 * @param string $key   Key.
	 * @param mixed  $value Value.
	 */
	public static function set_state( string $key, $value ): void {
		$state         = Store::get( self::STATE_OPTION, array() );
		$state         = is_array( $state ) ? $state : array();
		$state[ $key ] = $value;
		Store::set( self::STATE_OPTION, $state );
	}
}
