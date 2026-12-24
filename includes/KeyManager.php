<?php
/**
 * Secret header keys.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock;

use Pixelated\OriginLock\Cloudflare\ApiClient;
use Pixelated\OriginLock\Cloudflare\TransformRule;
use Pixelated\OriginLock\Errors\OriginLockException;
use Pixelated\OriginLock\Support\Store;

/**
 * Generates, validates and rotates the secret header key.
 *
 * A key moves through three slots so changing it never locks visitors out:
 *
 * - pending:  newly created and already accepted, but Cloudflare may not send it yet.
 * - current:  the key Cloudflare is sending.
 * - previous: the key before that, accepted for a short grace period.
 *
 * A pending key is promoted to current as soon as a request arrives with it
 * (proof that Cloudflare is sending it), or immediately after the Cloudflare
 * API confirms the update.
 */
final class KeyManager {

	public const OPTION        = 'pxol_keys';
	public const LENGTH        = 48;
	public const GRACE_SECONDS = HOUR_IN_SECONDS;
	private const ALPHABET     = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789';

	/**
	 * Generate a random key (letters and digits only, so it is safe in
	 * headers and .htaccess patterns without escaping).
	 */
	public static function generate(): string {
		$alphabet = self::ALPHABET;
		$max      = strlen( $alphabet ) - 1;
		$key      = '';
		for ( $i = 0; $i < self::LENGTH; $i++ ) {
			$key .= $alphabet[ random_int( 0, $max ) ];
		}
		return $key;
	}

	/**
	 * The stored key slots.
	 *
	 * @return array{current: string, pending: string, previous: string, previous_expires: int, rotated_at: int}
	 */
	public static function state(): array {
		$stored = Store::get( self::OPTION, array() );
		return array_merge(
			array(
				'current'          => '',
				'pending'          => '',
				'previous'         => '',
				'previous_expires' => 0,
				'rotated_at'       => 0,
			),
			is_array( $stored ) ? $stored : array()
		);
	}

	/**
	 * The key Cloudflare should be sending: pending if one is waiting, else current.
	 */
	public static function active(): string {
		$state = self::state();
		return '' !== $state['pending'] ? $state['pending'] : $state['current'];
	}

	/**
	 * Whether any key exists.
	 */
	public static function has_key(): bool {
		return '' !== self::active();
	}

	/**
	 * Every key currently accepted.
	 *
	 * @param int|null $now Current time (for tests).
	 * @return string[]
	 */
	public static function accepted( ?int $now = null ): array {
		$now   = $now ?? time();
		$state = self::state();
		$keys  = array( $state['current'], $state['pending'] );
		if ( '' !== $state['previous'] && $state['previous_expires'] > $now ) {
			$keys[] = $state['previous'];
		}
		return array_values( array_unique( array_filter( $keys ) ) );
	}

	/**
	 * Check a presented key in constant time.
	 *
	 * @param string $presented Header value.
	 * @return string Which slot matched (current, pending, previous) or '' for none.
	 */
	public static function match( string $presented ): string {
		if ( '' === $presented ) {
			return '';
		}
		$state = self::state();
		$found = '';
		foreach ( array( 'current', 'pending', 'previous' ) as $slot ) {
			if ( '' === $state[ $slot ] ) {
				continue;
			}
			if ( 'previous' === $slot && $state['previous_expires'] <= time() ) {
				continue;
			}
			if ( hash_equals( $state[ $slot ], $presented ) && '' === $found ) {
				$found = $slot;
			}
		}
		return $found;
	}

	/**
	 * Create a new pending key (manual mode, or the first step of rotation).
	 *
	 * @return string The new key.
	 */
	public static function create_pending(): string {
		$state            = self::state();
		$state['pending'] = self::generate();
		self::save( $state );
		Logger::log( Logger::INFO, Logger::CH_KEYS, '' === $state['current'] ? 'Created a new key.' : 'Created a new key. The old key stays valid until Cloudflare® starts sending the new one.' );
		return $state['pending'];
	}

	/**
	 * Promote the pending key to current; the old current key gets a grace period.
	 *
	 * @param string $reason Why (for the log).
	 */
	public static function promote_pending( string $reason ): void {
		$state = self::state();
		if ( '' === $state['pending'] ) {
			return;
		}
		if ( '' !== $state['current'] ) {
			$state['previous']         = $state['current'];
			$state['previous_expires'] = time() + (int) apply_filters( 'pxol_key_grace_seconds', self::GRACE_SECONDS );
		}
		$state['current']    = $state['pending'];
		$state['pending']    = '';
		$state['rotated_at'] = time();
		self::save( $state );
		Logger::log( Logger::INFO, Logger::CH_KEYS, 'The new key is now active (' . $reason . '). The old key is accepted for one more hour.' );
	}

	/**
	 * Throw away the pending key (e.g. the Cloudflare update failed).
	 */
	public static function discard_pending(): void {
		$state = self::state();
		if ( '' === $state['pending'] ) {
			return;
		}
		$state['pending'] = '';
		self::save( $state );
		Logger::log( Logger::INFO, Logger::CH_KEYS, 'Discarded the new key that was never used.' );
	}

	/**
	 * Stop accepting the previous key once its grace period is over.
	 *
	 * @return bool Whether anything changed.
	 */
	public static function expire_previous(): bool {
		$state = self::state();
		if ( '' === $state['previous'] || $state['previous_expires'] > time() ) {
			return false;
		}
		$state['previous']         = '';
		$state['previous_expires'] = 0;
		self::save( $state );
		Logger::log( Logger::DEBUG, Logger::CH_KEYS, 'The previous key\'s grace period ended; it is no longer accepted.' );
		return true;
	}

	/**
	 * Rotate the key through the Cloudflare API.
	 *
	 * Order matters: the new key is accepted locally before Cloudflare starts
	 * sending it, and is discarded if Cloudflare cannot be updated.
	 *
	 * @param TransformRule|null $rule Rule manager (injectable for tests).
	 * @throws OriginLockException With code cf_rule_sync_failed when Cloudflare cannot be updated.
	 */
	public static function rotate_via_api( ?TransformRule $rule = null ): void {
		$rule = $rule ?? new TransformRule( ApiClient::from_storage() );
		$key  = self::create_pending();
		try {
			$rule->sync( $key );
		} catch ( OriginLockException $e ) {
			self::discard_pending();
			Logger::log( Logger::ERROR, Logger::CH_KEYS, 'Changing the key failed; the old key stays active.', array_merge( array( 'code' => $e->error_code() ), $e->context() ) );
			throw new OriginLockException( 'cf_rule_sync_failed', $e->context(), $e );
		}
		self::promote_pending( 'Cloudflare® confirmed the update' );
	}

	/**
	 * Delete every key.
	 */
	public static function reset(): void {
		self::save(
			array(
				'current'          => '',
				'pending'          => '',
				'previous'         => '',
				'previous_expires' => 0,
				'rotated_at'       => 0,
			)
		);
		Logger::log( Logger::NOTICE, Logger::CH_KEYS, 'All keys were deleted.' );
	}

	/**
	 * Save the slots and notify listeners (e.g. to rewrite .htaccess).
	 *
	 * @param array<string, mixed> $state Slots.
	 */
	private static function save( array $state ): void {
		// Compare the stored slots, not accepted(): once the previous key's
		// grace period is over, accepted() already leaves it out, so clearing
		// it would look like no change and .htaccess would keep listing it.
		$slots  = static fn( array $s ): array => array( $s['current'] ?? '', $s['pending'] ?? '', $s['previous'] ?? '' );
		$before = $slots( self::state() );
		Store::set( self::OPTION, $state, true );
		if ( $slots( self::state() ) !== $before ) {
			/**
			 * Fires when the set of accepted keys changes.
			 */
			do_action( 'pxol_keys_changed' );
		}
	}
}
