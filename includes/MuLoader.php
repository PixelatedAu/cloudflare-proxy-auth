<?php
/**
 * Clean-up of the must-use loader from version 0.5.0 ("Keep Origin Lock
 * running"). That option was removed in 0.6.0: Origin Lock now stays an
 * ordinary plugin, and the Plugins screen limits what other administrators
 * can do with it (see Admin\PluginsScreen).
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock;

use Pixelated\OriginLock\Errors\OriginLockException;

/**
 * Removes the old loader file, only ever our own (marker check).
 */
final class MuLoader {

	public const FILE = 'pixelated-origin-lock-loader.php';

	/**
	 * Marks the file as ours, so only our own file is ever removed.
	 */
	private const MARKER = 'Managed by Pixelated Origin Lock for Cloudflare';

	/**
	 * Notices that 0.5.0 could leave behind.
	 */
	private const OLD_NOTICES = array( 'mu_loader_write_failed', 'mu_loader_running_inactive' );

	/**
	 * Path override for tests.
	 *
	 * @var string|null
	 */
	public static ?string $dir_override = null;

	/**
	 * The must-use plugins folder.
	 */
	public static function dir(): string {
		return self::$dir_override ?? WPMU_PLUGIN_DIR;
	}

	/**
	 * Full path of the loader.
	 */
	public static function path(): string {
		return rtrim( self::dir(), '/\\' ) . '/' . self::FILE;
	}

	/**
	 * Whether our loader file is in place.
	 */
	public static function installed(): bool {
		return is_readable( self::path() ) && false !== strpos( (string) file_get_contents( self::path() ), self::MARKER ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Local file.
	}

	/**
	 * Remove the loader if it is ours.
	 *
	 * @return bool Whether a file was removed.
	 * @throws OriginLockException When it is there but cannot be removed.
	 */
	public static function remove(): bool {
		if ( ! self::installed() ) {
			return false;
		}
		wp_delete_file( self::path() );
		clearstatcache();
		if ( file_exists( self::path() ) ) {
			throw new OriginLockException( 'mu_remove_failed', array( 'file' => self::path() ) );
		}
		Logger::log( Logger::INFO, Logger::CH_SETUP, 'Removed the must-use loader from version 0.5.0; it is no longer used.', array( 'file' => self::path() ) );
		return true;
	}

	/**
	 * Admin page loads: remove the old loader and its notices.
	 */
	public static function cleanup(): void {
		foreach ( self::OLD_NOTICES as $code ) {
			Notices::remove( $code );
		}
		try {
			if ( self::remove() ) {
				Notices::remove( 'mu_remove_failed' );
			}
		} catch ( OriginLockException $e ) {
			if ( ! isset( Notices::all()['mu_remove_failed'] ) ) {
				Notices::add( 'mu_remove_failed', $e->context() );
			}
		}
	}
}
