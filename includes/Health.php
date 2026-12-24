<?php
/**
 * Overall protection status.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock;

/**
 * One answer to "is this site protected right now?", for the WordPress
 * dashboard widget and anything else that needs a summary.
 */
final class Health {

	/**
	 * Current status.
	 *
	 * "deliberate" is true when protection is down because someone chose it
	 * (not set up, turned off, monitor mode, paused, emergency switch), so
	 * there is nothing to alert the administrator about.
	 *
	 * @return array{ok: bool, deliberate: bool, message: string, problems: string[]}
	 */
	public static function check(): array {
		$settings = Settings::all();
		$problems = array();
		foreach ( Notices::rendered() as $notice ) {
			if ( in_array( $notice['severity'], array( 'critical', 'error' ), true ) ) {
				$problems[] = $notice['title'];
			}
		}

		if ( Guard::bypassed() ) {
			return self::result( false, true, __( 'Protection is turned off in wp-config.php (the emergency switch is on).', 'pixelated-origin-lock' ), $problems );
		}
		if ( Settings::MODE_OFF === $settings['mode'] ) {
			$message = $settings['wizard_completed']
				? __( 'Protection is turned off.', 'pixelated-origin-lock' )
				: __( 'Origin Lock has not been set up yet.', 'pixelated-origin-lock' );
			return self::result( false, true, $message, $problems );
		}
		if ( Settings::MODE_MONITOR === $settings['mode'] ) {
			return self::result( false, true, __( 'Monitor mode: requests that do not come through Cloudflare® are logged, but not blocked yet.', 'pixelated-origin-lock' ), $problems );
		}
		if ( Pause::active() ) {
			/* translators: %s: e.g. "until 3:00 pm" */
			return self::result( false, true, sprintf( __( 'Blocking is paused %s.', 'pixelated-origin-lock' ), Pause::until_label() ), $problems );
		}
		if ( Settings::uses_key( (string) $settings['method'] ) && ! KeyManager::has_key() ) {
			$problems[] = __( 'There is no key, so Cloudflare® traffic cannot be recognised.', 'pixelated-origin-lock' );
		}
		if ( Settings::LAYER_HTACCESS === $settings['layer'] && ! Htaccess::status()['has_block'] ) {
			$problems[] = __( 'The Origin Lock rules are missing from .htaccess.', 'pixelated-origin-lock' );
		}
		if ( $problems ) {
			return self::result( false, false, __( 'Protection is on, but something needs attention.', 'pixelated-origin-lock' ), $problems );
		}
		return self::result( true, false, __( 'Requests that do not come through Cloudflare® are blocked.', 'pixelated-origin-lock' ), array() );
	}

	/**
	 * Build a result.
	 *
	 * @param bool     $ok         Protected.
	 * @param bool     $deliberate Chosen state rather than a fault.
	 * @param string   $message    Summary.
	 * @param string[] $problems   Problems found.
	 * @return array{ok: bool, deliberate: bool, message: string, problems: string[]}
	 */
	private static function result( bool $ok, bool $deliberate, string $message, array $problems ): array {
		return array(
			'ok'         => $ok,
			'deliberate' => $deliberate && ! $problems,
			'message'    => $message,
			'problems'   => array_values( array_unique( $problems ) ),
		);
	}
}
