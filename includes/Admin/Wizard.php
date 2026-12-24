<?php
/**
 * Setup wizard steps.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock\Admin;

use Pixelated\OriginLock\Scheduler;
use Pixelated\OriginLock\Settings;

/**
 * Step order, labels and the choices made so far in the setup wizard.
 *
 * Choices that change how protection works (method, where to block, key
 * management) start with nothing selected, unless only one option is
 * available. Once chosen, the choice is remembered when moving back and forth.
 */
final class Wizard {

	/**
	 * Settings that must be chosen explicitly in the wizard.
	 */
	public const CHOICES = array(
		'method' => 'method',
		'layer'  => 'layer',
		'key'    => 'key_source',
	);

	/**
	 * All steps in order.
	 *
	 * @return array<string, string>
	 */
	public static function all_steps(): array {
		return array(
			'check'    => __( 'Check', 'pixelated-origin-lock' ),
			'method'   => __( 'Method', 'pixelated-origin-lock' ),
			'layer'    => __( 'Blocking location', 'pixelated-origin-lock' ),
			'server'   => __( 'Server addresses', 'pixelated-origin-lock' ),
			'key'      => __( 'Key management', 'pixelated-origin-lock' ),
			'connect'  => __( 'Connect Cloudflare®', 'pixelated-origin-lock' ),
			'access'   => __( 'Who can manage', 'pixelated-origin-lock' ),
			'activate' => __( 'Turn on', 'pixelated-origin-lock' ),
			'done'     => __( 'Done', 'pixelated-origin-lock' ),
		);
	}

	/**
	 * Steps that apply with the current settings (no key step for the IP method).
	 *
	 * @return array<string, string>
	 */
	public static function steps(): array {
		$steps = self::all_steps();
		if ( ! Settings::uses_key() && self::chosen( 'method' ) ) {
			unset( $steps['key'] );
		}
		return $steps;
	}

	/**
	 * The current step from the URL.
	 */
	public static function current(): string {
		$step = isset( $_GET['step'] ) ? sanitize_key( wp_unslash( $_GET['step'] ) ) : 'check'; // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Navigation only.
		return array_key_exists( $step, self::steps() ) ? $step : 'check';
	}

	/**
	 * Position of a step, counted from 1.
	 *
	 * @param string $step Step.
	 */
	public static function number( string $step ): int {
		$index = array_search( $step, array_keys( self::steps() ), true );
		return false === $index ? 0 : $index + 1;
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

	/**
	 * Whether a setting has been chosen in the wizard (or the wizard was
	 * finished before, so the saved value is a real choice).
	 *
	 * @param string $field Setting name.
	 */
	public static function chosen( string $field ): bool {
		if ( Settings::get( 'wizard_completed' ) ) {
			return true;
		}
		return in_array( $field, (array) Scheduler::state( 'wizard_chosen' ), true );
	}

	/**
	 * Remember settings as chosen.
	 *
	 * @param string[] $fields Setting names.
	 */
	public static function mark_chosen( array $fields ): void {
		$chosen = array_values( array_unique( array_merge( (array) Scheduler::state( 'wizard_chosen' ), $fields ) ) );
		Scheduler::set_state( 'wizard_chosen', $chosen );
	}

	/**
	 * The value to show selected for a choice: the saved value once chosen,
	 * the only available option when there is just one, otherwise none.
	 *
	 * @param string   $field   Setting name.
	 * @param string[] $enabled Options that can be chosen.
	 */
	public static function selected( string $field, array $enabled ): string {
		if ( 1 === count( $enabled ) ) {
			return (string) reset( $enabled );
		}
		return self::chosen( $field ) ? (string) Settings::get( $field ) : '';
	}

	/**
	 * The setting a step requires, or '' when it has none.
	 *
	 * @param string $step Step.
	 */
	public static function required_field( string $step ): string {
		return self::CHOICES[ $step ] ?? '';
	}
}
