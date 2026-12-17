<?php
/**
 * Per-user dismissal of in-page hints.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock\Admin;

/**
 * A hint can be closed (hidden until the check behind it runs again) or
 * ignored (hidden for a long time). Stored per user, like WordPress's own
 * dismissed pointers.
 */
final class Hints {

	public const SSL_PERMISSION = 'ssl_permission';

	private const META = 'pxol_hints';

	/**
	 * How long "Ignore" hides a hint.
	 */
	public const IGNORE_FOR = 90 * DAY_IN_SECONDS;

	/**
	 * Hint keys that can be dismissed.
	 */
	private const KEYS = array( self::SSL_PERMISSION );

	/**
	 * Whether a hint is hidden for the current user.
	 *
	 * @param string $key        Hint.
	 * @param int    $check_time When the check behind the hint last ran.
	 */
	public static function hidden( string $key, int $check_time ): bool {
		$state = self::all()[ $key ] ?? array();
		if ( (int) ( $state['ignored_until'] ?? 0 ) > time() ) {
			return true;
		}
		return isset( $state['closed_at'] ) && (int) $state['closed_at'] >= $check_time;
	}

	/**
	 * Close (until the next check) or ignore a hint for the current user.
	 *
	 * @param string $key        Hint.
	 * @param string $how        "close" or "ignore".
	 * @param int    $check_time When the check behind the hint last ran.
	 */
	public static function dismiss( string $key, string $how, int $check_time ): bool {
		if ( ! in_array( $key, self::KEYS, true ) || ! in_array( $how, array( 'close', 'ignore' ), true ) ) {
			return false;
		}
		$all         = self::all();
		$all[ $key ] = 'ignore' === $how
			? array( 'ignored_until' => time() + self::IGNORE_FOR )
			: array( 'closed_at' => $check_time );
		update_user_meta( get_current_user_id(), self::META, $all );
		return true;
	}

	/**
	 * The current user's hint states.
	 *
	 * @return array<string, array<string, int>>
	 */
	private static function all(): array {
		$all = get_user_meta( get_current_user_id(), self::META, true );
		return is_array( $all ) ? $all : array();
	}
}
