<?php
/**
 * Temporarily stop blocking without turning protection off.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock;

/**
 * Pausing removes the .htaccess rules and stops blocking (requests that would
 * have been blocked are logged, like monitor mode) until a set time or until
 * someone resumes. Settings, keys and the Cloudflare rule are left alone, so
 * resuming needs no new checks.
 */
final class Pause {

	/**
	 * Value of paused_until for "until I turn it back on".
	 */
	public const INDEFINITE = -1;

	/**
	 * One-off event that ends a timed pause.
	 */
	public const HOOK = 'pxol_resume';

	/**
	 * Durations offered, in minutes (0 = until turned back on).
	 */
	public const DURATIONS = array( 10, 30, 60, 120, 240, 360, 720, 1440, 0 );

	/**
	 * Human label for a duration.
	 *
	 * @param int $minutes Minutes; 0 means until turned back on.
	 */
	public static function label( int $minutes ): string {
		if ( 0 === $minutes ) {
			return __( 'Until I turn it back on', 'pixelated-origin-lock' );
		}
		if ( $minutes < 60 ) {
			/* translators: %d: minutes */
			return sprintf( _n( '%d minute', '%d minutes', $minutes, 'pixelated-origin-lock' ), $minutes );
		}
		$hours = intdiv( $minutes, 60 );
		/* translators: %d: hours */
		return sprintf( _n( '%d hour', '%d hours', $hours, 'pixelated-origin-lock' ), $hours );
	}

	/**
	 * Whether blocking is paused right now.
	 */
	public static function active(): bool {
		$until = (int) Settings::get( 'paused_until' );
		return self::INDEFINITE === $until || $until > time();
	}

	/**
	 * When the pause ends: a timestamp, INDEFINITE, or 0 when not paused.
	 */
	public static function until(): int {
		return self::active() ? (int) Settings::get( 'paused_until' ) : 0;
	}

	/**
	 * Readable end of the pause in the site's time zone.
	 */
	public static function until_label(): string {
		$until = self::until();
		if ( self::INDEFINITE === $until ) {
			return __( 'until someone turns it back on', 'pixelated-origin-lock' );
		}
		/* translators: %s: date and time */
		return sprintf( __( 'until %s', 'pixelated-origin-lock' ), wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), $until ) );
	}

	/**
	 * Pause blocking.
	 *
	 * @param int $minutes Minutes; 0 means until turned back on.
	 * @throws Errors\OriginLockException When protection is not on or the rules cannot be removed.
	 * @throws \Throwable When removing the rules fails unexpectedly (the pause is undone first).
	 */
	public static function start( int $minutes ): void {
		if ( Settings::MODE_ENFORCE !== Settings::get( 'mode' ) ) {
			throw new Errors\OriginLockException( 'pause_not_enforcing' );
		}
		$until = $minutes > 0 ? time() + $minutes * MINUTE_IN_SECONDS : self::INDEFINITE;

		// Save first so the rules are not put straight back by a repair.
		Settings::update( array( 'paused_until' => $until ) );
		try {
			Htaccess::remove_block();
		} catch ( \Throwable $e ) {
			Settings::update( array( 'paused_until' => 0 ) );
			throw $e;
		}

		wp_clear_scheduled_hook( self::HOOK );
		if ( $minutes > 0 ) {
			wp_schedule_single_event( $until, self::HOOK );
		}
		Notices::add( 'protection_paused', array( 'until' => self::until_label() ) );
		$user = wp_get_current_user();
		Logger::log(
			Logger::WARNING,
			Logger::CH_SETUP,
			sprintf( 'Blocking paused %s. Requests that would be blocked are logged but allowed.', $minutes > 0 ? 'for ' . self::label( $minutes ) : 'until turned back on' ),
			array( 'by' => $user->exists() ? $user->user_login : 'system' )
		);
	}

	/**
	 * End the pause and put the rules back.
	 *
	 * @param string $why Reason for the log.
	 */
	public static function resume( string $why ): void {
		if ( 0 === (int) Settings::get( 'paused_until' ) ) {
			return;
		}
		Settings::update( array( 'paused_until' => 0 ) );
		wp_clear_scheduled_hook( self::HOOK );
		Notices::remove( 'protection_paused' );
		Configurator::refresh_htaccess();
		Logger::log( Logger::NOTICE, Logger::CH_SETUP, 'Blocking resumed (' . $why . ').' );
	}

	/**
	 * Forget a pause without touching .htaccess (used when the mode changes).
	 */
	public static function clear(): void {
		if ( 0 !== (int) Settings::get( 'paused_until' ) ) {
			Settings::update( array( 'paused_until' => 0 ) );
		}
		wp_clear_scheduled_hook( self::HOOK );
		Notices::remove( 'protection_paused' );
	}

	/**
	 * Resume a timed pause whose time is up. Runs on every request so the
	 * pause ends on time even if WP-Cron is late; it is a no-op otherwise.
	 */
	public static function maybe_expire(): void {
		$until = (int) Settings::get( 'paused_until' );
		if ( $until > 0 && $until <= time() ) {
			self::resume( 'pause time ended' );
		}
	}
}
