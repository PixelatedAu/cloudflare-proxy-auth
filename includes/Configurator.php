<?php
/**
 * Turns protection on and off safely.
 *
 * @package Pixelated\OriginLock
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
	 * @param bool                 $force          Enforce even if the path through Cloudflare cannot be verified.
	 * @return string[] Warnings worth showing.
	 * @throws OriginLockException When it is not safe or not possible.
	 */
	public static function apply( string $mode, array $browser_server, bool $force = false ): array {
		if ( Settings::MODE_OFF === $mode ) {
			self::disable();
			return array();
		}

		$settings = Settings::all();
		$server   = Environment::server();
		$warnings = array();

		// Prerequisites.
		if ( Settings::METHOD_KEY === $settings['method'] && ! KeyManager::has_key() ) {
			throw new OriginLockException( 'key_missing' );
		}
		if ( Settings::METHOD_IP === $settings['method'] && Detector::ip_method_blocked() ) {
			throw new OriginLockException( 'ip_method_unavailable' );
		}
		if ( Settings::LAYER_HTACCESS === $settings['layer'] ) {
			if ( ! Environment::supports_htaccess( $server ) ) {
				throw new OriginLockException( 'htaccess_unsupported_server', array( 'server' => Environment::label( $server ) ) );
			}
			if ( Settings::METHOD_IP === $settings['method'] && ! Environment::supports_htaccess_require( $server ) ) {
				throw new OriginLockException( 'htaccess_ip_unsupported', array( 'server' => Environment::label( $server ) ) );
			}
		}

		// Check real traffic gets through before blocking anything.
		if ( Settings::MODE_ENFORCE === $mode ) {
			$warnings = array_merge( $warnings, self::verify_path( $settings, $browser_server, $force ) );
		}

		if ( Settings::MODE_ENFORCE === $mode && Settings::LAYER_HTACCESS === $settings['layer'] ) {
			self::write_htaccess_with_self_test();
			if ( Settings::METHOD_IP === $settings['method'] ) {
				$conflicts = Htaccess::conflicts( (string) file_get_contents( Htaccess::path() ) ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Local file.
				if ( $conflicts ) {
					Notices::add( 'htaccess_conflicting_require', array( 'line' => $conflicts[0] ) );
				} else {
					Notices::remove( 'htaccess_conflicting_require' );
				}
			}
		} else {
			Htaccess::remove_block();
		}

		Pause::clear();
		Settings::update( array( 'mode' => $mode ) );
		Notices::remove( 'htaccess_rules_not_applied' );
		Logger::log(
			Logger::NOTICE,
			Logger::CH_SETUP,
			Settings::MODE_ENFORCE === $mode ? 'Protection turned on: requests not coming through Cloudflare are now blocked.' : 'Monitor mode turned on: requests that would be blocked are logged but allowed.',
			array(
				'method' => $settings['method'],
				'layer'  => $settings['layer'],
				'forced' => $force,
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
	 * The .htaccess block for the given settings.
	 *
	 * @param array<string, mixed> $settings Settings.
	 */
	public static function block( array $settings ): string {
		$server_ips = (array) $settings['server_ips'];
		if ( Settings::METHOD_IP === $settings['method'] ) {
			$ranges = IpRanges::current();
			return Rules::htaccess_ip( $ranges['v4'], $ranges['v6'], $server_ips );
		}
		return Rules::htaccess_key( (string) $settings['header_name'], KeyManager::accepted(), $server_ips );
	}

	/**
	 * Confirm that requests through Cloudflare will pass the check.
	 *
	 * @param array<string, mixed> $settings       Settings.
	 * @param array<string, mixed> $browser_server Admin request's $_SERVER.
	 * @param bool                 $force          Accept an unverifiable path.
	 * @return string[] Warnings.
	 * @throws OriginLockException When traffic through Cloudflare would be blocked.
	 */
	private static function verify_path( array $settings, array $browser_server, bool $force ): array {
		$observations = array( Probe::observe( $browser_server ) );
		$probe        = Probe::self_request();
		if ( $probe['ok'] && is_array( $probe['data'] ) ) {
			$observations[] = $probe['data'];
		}

		$via_cf = array_filter( $observations, static fn( $o ) => ! empty( $o['via_cloudflare'] ) );
		if ( ! $via_cf ) {
			if ( $force ) {
				Logger::log( Logger::WARNING, Logger::CH_SETUP, 'Protection was turned on without confirming that requests through Cloudflare pass. The administrator chose to continue.' );
				return array( __( 'The path through Cloudflare could not be verified. Check your site in a private browser window now.', 'pixelated-origin-lock' ) );
			}
			throw new OriginLockException( 'cannot_verify_path' );
		}

		foreach ( $via_cf as $observed ) {
			if ( Settings::METHOD_IP === $settings['method'] ) {
				if ( empty( $observed['remote_is_cf'] ) ) {
					throw new OriginLockException( 'ip_method_unavailable' );
				}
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
				KeyManager::promote_pending( 'seen during the activation check' );
			}
		}
		return array();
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
