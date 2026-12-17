<?php
/**
 * Persistent problems shown to administrators.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock;

use Pixelated\OriginLock\Errors\ErrorCatalog;
use Pixelated\OriginLock\Errors\OriginLockException;
use Pixelated\OriginLock\Support\Store;

/**
 * Stores active problems (by catalogue code) until they are resolved or
 * dismissed, plus one-off results of the last admin action ("flash").
 */
final class Notices {

	public const OPTION = 'pxol_notices';

	/**
	 * Record an active problem. Re-adding the same code refreshes it.
	 *
	 * @param string               $code    Catalogue code.
	 * @param array<string, mixed> $context Placeholder values.
	 */
	public static function add( string $code, array $context = array() ): void {
		$all          = self::all();
		$all[ $code ] = array(
			'context' => $context,
			'time'    => time(),
		);
		Store::set( self::OPTION, $all );
	}

	/**
	 * Clear a problem.
	 *
	 * @param string $code Catalogue code.
	 */
	public static function remove( string $code ): void {
		$all = self::all();
		if ( isset( $all[ $code ] ) ) {
			unset( $all[ $code ] );
			Store::set( self::OPTION, $all );
		}
	}

	/**
	 * Active problems.
	 *
	 * @return array<string, array{context: array<string, mixed>, time: int}>
	 */
	public static function all(): array {
		$all = Store::get( self::OPTION, array() );
		return is_array( $all ) ? $all : array();
	}

	/**
	 * Active problems as rendered catalogue entries, most severe first.
	 *
	 * @return array<int, array<string, mixed>>
	 */
	public static function rendered(): array {
		$order = array(
			'critical' => 0,
			'error'    => 1,
			'warning'  => 2,
			'info'     => 3,
		);
		$out   = array();
		foreach ( self::all() as $code => $notice ) {
			if ( ! ErrorCatalog::has( $code ) ) {
				continue; // Retired notice from an older version.
			}
			$entry         = ErrorCatalog::get( $code, $notice['context'] );
			$entry['time'] = $notice['time'];
			$out[]         = $entry;
		}
		usort(
			$out,
			static function ( $a, $b ) use ( $order ) {
				return ( $order[ $a['severity'] ] ?? 9 ) <=> ( $order[ $b['severity'] ] ?? 9 );
			}
		);
		return $out;
	}

	/**
	 * Store the result of an admin action for the next page load of this user.
	 *
	 * @param string               $type    success|error|warning|info.
	 * @param string               $message Message (for success/info), or a catalogue code for errors.
	 * @param array<string, mixed> $context Catalogue context for errors.
	 */
	public static function flash( string $type, string $message, array $context = array() ): void {
		$user = get_current_user_id();
		$list = get_transient( 'pxol_flash_' . $user );
		$list = is_array( $list ) ? $list : array();

		$list[] = array(
			'type'    => $type,
			'message' => $message,
			'context' => $context,
		);
		set_transient( 'pxol_flash_' . $user, $list, 5 * MINUTE_IN_SECONDS );
	}

	/**
	 * Flash an exception: known errors get their catalogue text, unknown
	 * ones are logged and shown with a log reference.
	 *
	 * @param \Throwable $e       The error.
	 * @param string     $channel Log channel for unknown errors.
	 */
	public static function flash_exception( \Throwable $e, string $channel = Logger::CH_SYSTEM ): void {
		if ( $e instanceof OriginLockException ) {
			Logger::log( Logger::ERROR, $channel, $e->getMessage(), array_merge( array( 'code' => $e->error_code() ), $e->context() ) );
			self::flash( 'error', $e->error_code(), $e->context() );
			return;
		}
		$id = Logger::exception( $e, $channel );
		self::flash(
			'error',
			'unknown',
			array(
				'detail' => $e->getMessage(),
				'log_id' => $id ? $id : '?',
			)
		);
	}

	/**
	 * Take (and clear) this user's flashed messages.
	 *
	 * @return array<int, array{type: string, message: string, context: array<string, mixed>}>
	 */
	public static function take_flash(): array {
		$key  = 'pxol_flash_' . get_current_user_id();
		$list = get_transient( $key );
		delete_transient( $key );
		return is_array( $list ) ? $list : array();
	}
}
