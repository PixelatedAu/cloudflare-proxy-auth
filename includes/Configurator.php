<?php
/**
 * Turns protection on and off safely.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock;

use Pixelated\OriginLock\Cloudflare\Detector;
use Pixelated\OriginLock\Cloudflare\IpRanges;
use Pixelated\OriginLock\Errors\OriginLockException;
use Pixelated\OriginLock\Server\Environment;

/**
 * Applies a mode (off, monitor or enforce) only after checking it will not
 * lock visitors out, and rolls back .htaccess changes that fail a live test.
 */
final class Configurator {

	/**
	 * Apply a mode with the saved method and layer.
	 *
	 * @param string               $mode           off|monitor|enforce.
	 * @param array<string, mixed> $browser_server $_SERVER of the admin request that asked for this.
	 * @return string[] Warnings worth showing.
	 * @throws OriginLockException When it is not safe or not possible.
	 */
	public static function apply( string $mode, array $browser_server ): array {
		if ( Settings::MODE_OFF === $mode ) {
			self::disable();
			return array();
		}

		$settings = Settings::all();
		$server   = Environment::server();
		$warnings = array();

		// Prerequisites.
		$uses_key = Settings::uses_key( (string) $settings['method'] );
		$uses_ip  = Settings::uses_ip( (string) $settings['method'] );
		if ( $uses_key && ! KeyManager::has_key() ) {
			throw new OriginLockException( 'key_missing' );
		}
		if ( $uses_ip && Detector::ip_method_blocked() ) {
			throw new OriginLockException( 'ip_method_unavailable' );
		}
		if ( Settings::LAYER_HTACCESS === $settings['layer'] ) {
			if ( ! Environment::supports_htaccess( $server ) ) {
				throw new OriginLockException( 'htaccess_unsupported_server', array( 'server' => Environment::label( $server ) ) );
			}
			if ( $uses_ip && ! Environment::supports_htaccess_require( $server ) ) {
				throw new OriginLockException( 'htaccess_ip_unsupported', array( 'server' => Environment::label( $server ) ) );
			}
			if ( $uses_ip && ! $uses_key && Detector::ip_check_in_wordpress_only() ) {
				throw new OriginLockException( 'htaccess_ip_rewritten' );
			}
		}

		// Check real traffic gets through before blocking anything.
		if ( Settings::MODE_ENFORCE === $mode ) {
			self::verify_path( $settings, $browser_server );
		}

		if ( Settings::MODE_ENFORCE === $mode && Settings::LAYER_HTACCESS === $settings['layer'] ) {
			self::write_htaccess_with_self_test();
		} else {
			Htaccess::remove_block();
		}

		Pause::clear();
		Settings::update( array( 'mode' => $mode ) );
		self::check_conflicts();
		Notices::remove( 'htaccess_rules_not_applied' );
		Logger::log(
			Logger::NOTICE,
			Logger::CH_SETUP,
			Settings::MODE_ENFORCE === $mode ? 'Protection turned on: requests not coming through Cloudflare® are now blocked.' : 'Monitor mode turned on: requests that would be blocked are logged but allowed.',
			array(
				'method' => $settings['method'],
				'layer'  => $settings['layer'],
			)
		);
		return $warnings;
	}

	/**
	 * Turn protection off and remove the .htaccess block.
	 */
	public static function disable(): void {
		Pause::clear();
		try {
			Htaccess::remove_block();
		} finally {
			Settings::update( array( 'mode' => Settings::MODE_OFF ) );
			Notices::remove( 'htaccess_conflicting_require' );
			Logger::log( Logger::NOTICE, Logger::CH_SETUP, 'Protection turned off.' );
		}
	}

	/**
	 * Rebuild the .htaccess block after keys, IPs or settings change.
	 * Called automatically; failures become admin notices.
	 */
	public static function refresh_htaccess(): void {
		$settings = Settings::all();
		if ( Settings::MODE_ENFORCE !== $settings['mode'] || Settings::LAYER_HTACCESS !== $settings['layer'] || Guard::bypassed() || Pause::active() ) {
			return;
		}
		try {
			Htaccess::write_block( self::block( $settings ) );
			self::check_conflicts();
		} catch ( OriginLockException $e ) {
			Notices::add( $e->error_code(), $e->context() );
			Logger::log( Logger::ERROR, Logger::CH_HTACCESS, 'Could not update .htaccess: ' . $e->getMessage(), $e->context() );
		} catch ( \Throwable $e ) {
			$id = Logger::exception( $e, Logger::CH_HTACCESS );
			Notices::add(
				'unknown',
				array(
					'detail' => $e->getMessage(),
					'log_id' => $id,
				)
			);
		}
	}

	/**
	 * The method the .htaccess block enforces. With both checks on a server
	 * that replaces the Cloudflare address before .htaccess runs, the block
	 * checks the key and WordPress checks both.
	 *
	 * @param array<string, mixed> $settings Settings.
	 */
	public static function block_method( array $settings ): string {
		$method = (string) $settings['method'];
		if ( Settings::METHOD_BOTH === $method && Detector::ip_check_in_wordpress_only() ) {
			return Settings::METHOD_KEY;
		}
		return $method;
	}

	/**
	 * Warn about another access rule in .htaccess (such as "Require all
	 * granted") only while the plugin's own block holds "Require ip" rules
	 * it could cancel. Rewrite rules (the key check) and WordPress's own IP
	 * check are not affected, so otherwise any earlier warning is removed.
	 */
	public static function check_conflicts(): void {
		$settings  = Settings::all();
		$applies   = Settings::MODE_ENFORCE === $settings['mode']
			&& Settings::LAYER_HTACCESS === $settings['layer']
			&& Settings::uses_ip( self::block_method( $settings ) );
		$path      = Htaccess::path();
		$conflicts = $applies && file_exists( $path ) ? Htaccess::conflicts( (string) file_get_contents( $path ) ) : array(); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Local file.
		if ( $conflicts ) {
			Notices::add( 'htaccess_conflicting_require', array( 'line' => $conflicts[0] ) );
		} else {
			Notices::remove( 'htaccess_conflicting_require' );
		}
	}

	/**
	 * The .htaccess block for the given settings.
	 *
	 * @param array<string, mixed> $settings Settings.
	 */
	public static function block( array $settings ): string {
		$method = self::block_method( $settings );
		$ranges = Settings::uses_ip( $method ) ? IpRanges::current() : array(
			'v4' => array(),
			'v6' => array(),
		);
		$keys   = Settings::uses_key( $method ) ? KeyManager::accepted() : array();
		return Rules::htaccess( $method, (string) $settings['header_name'], $keys, $ranges['v4'], $ranges['v6'], (array) $settings['server_ips'] );
	}

	/**
	 * Confirm that requests through Cloudflare will pass the check.
	 * Blocking is never turned on without this confirmation: there is no
	 * override, because a wrong guess locks every visitor out.
	 *
	 * @param array<string, mixed> $settings       Settings.
	 * @param array<string, mixed> $browser_server Admin request's $_SERVER.
	 * @throws OriginLockException When traffic through Cloudflare would be blocked.
	 */
	private static function verify_path( array $settings, array $browser_server ): void {
		$observations = array( Probe::observe( $browser_server ) );
		$probe        = Probe::self_request();
		if ( $probe['ok'] && is_array( $probe['data'] ) ) {
			$observations[] = $probe['data'];
		}

		$via_cf = array_filter( $observations, static fn( $o ) => ! empty( $o['via_cloudflare'] ) );
		if ( ! $via_cf ) {
			throw new OriginLockException( 'cannot_verify_path' );
		}

		foreach ( $via_cf as $observed ) {
			$peer_ok = '' !== (string) $settings['peer_var'] && (string) ( $observed['peer_var'] ?? '' ) === (string) $settings['peer_var'];
			if ( Settings::uses_ip( (string) $settings['method'] ) && empty( $observed['remote_is_cf'] ) && ! $peer_ok ) {
				throw new OriginLockException( 'ip_method_unavailable' );
			}
			if ( ! Settings::uses_key( (string) $settings['method'] ) ) {
				continue;
			}
			if ( '' === (string) ( $observed['key_slot'] ?? '' ) ) {
				throw new OriginLockException(
					'key_not_received',
					array(
						'header' => $settings['header_name'],
						'state'  => empty( $observed['header_present'] ) ? __( 'missing', 'pixelated-origin-lock' ) : __( 'present but did not match the key', 'pixelated-origin-lock' ),
					)
				);
			}
			if ( 'pending' === $observed['key_slot'] ) {
				KeyManager::promote_pending( 'seen while turning protection on' );
			}
		}
	}

	/**
	 * Write the block, then test the site through Cloudflare and roll back on failure.
	 *
	 * @throws OriginLockException When writing fails or the test shows the site is blocked.
	 */
	private static function write_htaccess_with_self_test(): void {
		Htaccess::write_block( self::block( Settings::all() ) );

		$probe = Probe::self_request();
		if ( ! $probe['ok'] && in_array( $probe['status'], array( 403, 500 ), true ) ) {
			Htaccess::restore_backup();
			throw new OriginLockException( 'htaccess_self_test_failed', array( 'status' => 'HTTP ' . $probe['status'] ) );
		}
		if ( ! $probe['ok'] ) {
			Logger::log( Logger::WARNING, Logger::CH_HTACCESS, 'Could not test the site after writing .htaccess; the rules were kept.', array( 'error' => $probe['error'] ) );
		}
	}
}
