<?php
/**
 * WP-CLI commands.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock;

use Pixelated\OriginLock\Cloudflare\IpRanges;
use Pixelated\OriginLock\Errors\OriginLockException;

/**
 * Manage Pixelated Origin Lock from the command line. Useful as a way back in
 * if the site is locked out.
 */
final class Cli {

	/**
	 * Show the current configuration and state.
	 *
	 * ## EXAMPLES
	 *
	 *     wp origin-lock status
	 *
	 * @param array<int, string>    $args       Positional arguments.
	 * @param array<string, string> $assoc_args Named arguments.
	 */
	public function status( $args, $assoc_args ): void {
		unset( $args, $assoc_args );
		$settings = Settings::all();
		$keys     = KeyManager::state();
		$ranges   = IpRanges::current();
		$htaccess = Htaccess::status();
		$rows     = array(
			array(
				'Setting' => 'Mode',
				'Value'   => $settings['mode'],
			),
			array(
				'Setting' => 'Method',
				'Value'   => $settings['method'],
			),
			array(
				'Setting' => 'Blocking location',
				'Value'   => $settings['layer'],
			),
			array(
				'Setting' => 'Header',
				'Value'   => $settings['header_name'],
			),
			array(
				'Setting' => 'Key source',
				'Value'   => $settings['key_source'],
			),
			array(
				'Setting' => 'Key set',
				'Value'   => '' !== $keys['current'] ? 'yes' : 'no',
			),
			array(
				'Setting' => 'Pending key',
				'Value'   => '' !== $keys['pending'] ? 'yes' : 'no',
			),
			array(
				'Setting' => 'Key last changed',
				'Value'   => $keys['rotated_at'] ? gmdate( 'Y-m-d H:i', $keys['rotated_at'] ) . ' UTC' : 'never',
			),
			array(
				'Setting' => 'Server addresses',
				'Value'   => implode( ', ', $settings['server_ips'] ),
			),
			array(
				'Setting' => 'Cloudflare® IP list',
				'Value'   => $ranges['source'] . ' (' . $ranges['date'] . ')',
			),
			array(
				'Setting' => '.htaccess rules',
				'Value'   => $htaccess['has_block'] ? 'present' : 'absent',
			),
			array(
				'Setting' => 'Emergency switch',
				'Value'   => Guard::bypassed() ? 'ON' : 'off',
			),
		);
		\WP_CLI\Utils\format_items( 'table', $rows, array( 'Setting', 'Value' ) );
	}

	/**
	 * Turn protection off and remove the .htaccess rules.
	 *
	 * ## EXAMPLES
	 *
	 *     wp origin-lock off
	 *
	 * @param array<int, string>    $args       Positional arguments.
	 * @param array<string, string> $assoc_args Named arguments.
	 */
	public function off( $args, $assoc_args ): void {
		unset( $args, $assoc_args );
		Configurator::disable();
		\WP_CLI::success( 'Protection is off and the .htaccess rules were removed.' );
	}

	/**
	 * Pause blocking for a while (or until resumed).
	 *
	 * ## OPTIONS
	 *
	 * [--minutes=<minutes>]
	 * : How long to pause. One of 10, 30, 60, 120, 240, 360, 720, 1440. Leave out to pause until resumed.
	 *
	 * ## EXAMPLES
	 *
	 *     wp origin-lock pause --minutes=30
	 *     wp origin-lock pause
	 *
	 * @param array<int, string>    $args       Positional arguments.
	 * @param array<string, string> $assoc_args Named arguments.
	 */
	public function pause( $args, $assoc_args ): void {
		unset( $args );
		$minutes = (int) ( $assoc_args['minutes'] ?? 0 );
		if ( ! in_array( $minutes, Pause::DURATIONS, true ) ) {
			\WP_CLI::error( 'Use one of: ' . implode( ', ', array_filter( Pause::DURATIONS ) ) . ' minutes, or leave out --minutes.' );
		}
		try {
			Pause::start( $minutes );
			\WP_CLI::success( 'Blocking is paused ' . Pause::until_label() . '.' );
		} catch ( OriginLockException $e ) {
			\WP_CLI::error( $e->getMessage() );
		}
	}

	/**
	 * Resume blocking after a pause.
	 *
	 * ## EXAMPLES
	 *
	 *     wp origin-lock resume
	 *
	 * @param array<int, string>    $args       Positional arguments.
	 * @param array<string, string> $assoc_args Named arguments.
	 */
	public function resume( $args, $assoc_args ): void {
		unset( $args, $assoc_args );
		Pause::resume( 'resumed with WP-CLI' );
		\WP_CLI::success( 'Blocking is on.' );
	}

	/**
	 * Change (rotate) the key now through the Cloudflare® API.
	 *
	 * ## EXAMPLES
	 *
	 *     wp origin-lock rotate
	 *
	 * @param array<int, string>    $args       Positional arguments.
	 * @param array<string, string> $assoc_args Named arguments.
	 */
	public function rotate( $args, $assoc_args ): void {
		unset( $args, $assoc_args );
		try {
			KeyManager::rotate_via_api();
			\WP_CLI::success( 'The key was changed and Cloudflare® was updated.' );
		} catch ( OriginLockException $e ) {
			\WP_CLI::error( $e->getMessage() );
		}
	}

	/**
	 * Refresh the Cloudflare® IP list.
	 *
	 * ## EXAMPLES
	 *
	 *     wp origin-lock refresh-ips
	 *
	 * @subcommand refresh-ips
	 *
	 * @param array<int, string>    $args       Positional arguments.
	 * @param array<string, string> $assoc_args Named arguments.
	 */
	public function refresh_ips( $args, $assoc_args ): void {
		unset( $args, $assoc_args );
		try {
			$result = IpRanges::refresh();
			\WP_CLI::success( $result['pending'] ? 'The list changed a lot and needs your approval in WordPress: Origin Lock > Settings > Key and Cloudflare®.' : ( $result['changed'] ? 'The IP list was updated.' : 'The IP list is up to date.' ) );
		} catch ( OriginLockException $e ) {
			\WP_CLI::error( $e->getMessage() );
		}
	}

	/**
	 * Delete old log entries.
	 *
	 * ## OPTIONS
	 *
	 * [--days=<days>]
	 * : Keep this many days. Defaults to the configured retention.
	 *
	 * @param array<int, string>    $args       Positional arguments.
	 * @param array<string, string> $assoc_args Named arguments.
	 */
	public function purge( $args, $assoc_args ): void {
		unset( $args );
		$days = isset( $assoc_args['days'] ) ? (int) $assoc_args['days'] : null;
		\WP_CLI::success( sprintf( 'Deleted %d log entries.', Logger::purge( $days ) ) );
	}
}
