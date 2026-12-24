<?php
/**
 * The list of integrations.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock\Integrations;

use Pixelated\OriginLock\Logger;

/**
 * Collects the built-in integrations and any that other plugins register,
 * and asks them questions without letting a faulty one break the page.
 */
final class Registry {

	/**
	 * Version of the Integration contract. Raise it when a question is added
	 * or changes meaning; integrations written for a newer version than this
	 * are skipped.
	 */
	public const CONTRACT = 1;

	/**
	 * Oldest contract version still understood.
	 */
	private const OLDEST = 1;

	/**
	 * Problems already logged during this request.
	 *
	 * @var array<string, bool>
	 */
	private static array $logged = array();

	/**
	 * The integrations that ship with the plugin.
	 *
	 * @return Integration[]
	 */
	private static function built_in(): array {
		return array(
			new Wordfence(),
			new KadenceSecurity(),
			new LimitLoginAttempts(),
			new AllInOneSecurity(),
			new ReallySimpleSecurity(),
			new ManageWp(),
			new MainWp(),
			new Jetpack(),
		);
	}

	/**
	 * Every usable integration, by id. A built-in one cannot be replaced.
	 *
	 * @return array<string, Integration>
	 */
	public static function all(): array {
		$list = self::built_in();
		try {
			/**
			 * Filters the integrations added by other plugins. Add objects that
			 * extend Pixelated\OriginLock\Integrations\Integration.
			 *
			 * @param Integration[] $added Default empty.
			 */
			$added = apply_filters( 'pxol_integrations', array() );
		} catch ( \Throwable $e ) {
			self::problem( 'the pxol_integrations filter', self::where( $e ) );
			$added = array();
		}
		foreach ( is_array( $added ) ? $added : array() as $integration ) {
			$list[] = $integration;
		}

		$all = array();
		foreach ( $list as $integration ) {
			if ( ! $integration instanceof Integration ) {
				self::problem( get_debug_type( $integration ), 'It does not extend the Integration class.' );
				continue;
			}
			try {
				$id       = $integration->id();
				$contract = $integration->contract();
			} catch ( \Throwable $e ) {
				self::problem( self::class_of( $integration ), self::where( $e ) );
				continue;
			}
			if ( ! preg_match( '/^[a-z0-9-]{1,50}$/', $id ) || isset( $all[ $id ] ) ) {
				self::problem( self::class_of( $integration ), 'Its id is not valid or already in use.' );
				continue;
			}
			if ( $contract < self::OLDEST || $contract > self::CONTRACT ) {
				self::problem( $id, sprintf( 'It was written for version %1$d of the integration contract; this version of Origin Lock supports %2$d to %3$d.', $contract, self::OLDEST, self::CONTRACT ) );
				continue;
			}
			$all[ $id ] = $integration;
		}
		return $all;
	}

	/**
	 * The integrations whose plugin is running, by id.
	 *
	 * @return array<string, Integration>
	 */
	public static function active(): array {
		return array_filter( self::all(), static fn( $i ) => true === self::ask( $i, static fn() => $i->active(), false ) );
	}

	/**
	 * Ask an integration something. If it fails, log it once and carry on.
	 *
	 * @param Integration $integration The integration.
	 * @param callable    $question    Calls it.
	 * @param mixed       $fallback    Answer when it fails.
	 * @return mixed
	 */
	public static function ask( Integration $integration, callable $question, $fallback ) {
		try {
			return $question();
		} catch ( \Throwable $e ) {
			try {
				$who = $integration->id();
			} catch ( \Throwable $unnamed ) {
				$who = self::class_of( $integration );
			}
			self::problem( $who, self::where( $e ) );
			return $fallback;
		}
	}

	/**
	 * An integration's class. Anonymous classes carry their file's path after a NUL byte.
	 *
	 * @param object $integration The integration.
	 */
	private static function class_of( object $integration ): string {
		return explode( "\0", get_class( $integration ) )[0];
	}

	/**
	 * What failed and where. Never the message: it is written by other code
	 * and could hold a visitor's address.
	 *
	 * @param \Throwable $e The error.
	 */
	private static function where( \Throwable $e ): string {
		return sprintf( '%1$s in %2$s, line %3$d', self::class_of( $e ), basename( $e->getFile() ), $e->getLine() );
	}

	/**
	 * Log a problem with an integration, once per request.
	 *
	 * @param string $who    Integration.
	 * @param string $reason What went wrong.
	 */
	private static function problem( string $who, string $reason ): void {
		$key = $who . '|' . $reason;
		if ( isset( self::$logged[ $key ] ) ) {
			return;
		}
		self::$logged[ $key ] = true;
		Logger::log(
			Logger::WARNING,
			Logger::CH_DETECTION,
			sprintf( 'An integration with another plugin did not work and was skipped: %s', $who ),
			array( 'reason' => $reason )
		);
	}
}
