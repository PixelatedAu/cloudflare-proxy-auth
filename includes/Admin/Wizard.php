<?php
/**
 * Setup wizard steps.
 *
 * @package Pixelated\OriginLock
 */

namespace Pixelated\OriginLock\Admin;

/**
 * Step order and labels for the setup wizard.
 */
final class Wizard {

	/**
	 * Steps in order.
	 *
	 * @return array<string, string>
	 */
	public static function steps(): array {
		return array(
			'check'    => __( 'Check', 'pixelated-origin-lock' ),
			'method'   => __( 'Method', 'pixelated-origin-lock' ),
			'layer'    => __( 'Where to block', 'pixelated-origin-lock' ),
			'server'   => __( 'Server addresses', 'pixelated-origin-lock' ),
			'connect'  => __( 'Connect Cloudflare', 'pixelated-origin-lock' ),
			'activate' => __( 'Turn on', 'pixelated-origin-lock' ),
			'done'     => __( 'Done', 'pixelated-origin-lock' ),
		);
	}

	/**
	 * The current step from the URL.
	 */
	public static function current(): string {
		$step = isset( $_GET['step'] ) ? sanitize_key( wp_unslash( $_GET['step'] ) ) : 'check'; // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Navigation only.
		return array_key_exists( $step, self::steps() ) ? $step : 'check';
	}

	/**
	 * The step after this one.
	 *
	 * @param string $step Step.
	 */
	public static function next_step( string $step ): string {
		$keys  = array_keys( self::steps() );
		$index = array_search( $step, $keys, true );
		if ( false === $index ) {
			return 'check';
		}
		return $keys[ min( $index + 1, count( $keys ) - 1 ) ];
	}

	/**
	 * The step before this one, or '' for the first.
	 *
	 * @param string $step Step.
	 */
	public static function previous_step( string $step ): string {
		$keys  = array_keys( self::steps() );
		$index = array_search( $step, $keys, true );
		return ( false === $index || 0 === $index ) ? '' : $keys[ $index - 1 ];
	}
}
