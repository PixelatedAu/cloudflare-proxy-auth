<?php
/**
 * Optional must-use loader: a small file in wp-content/mu-plugins that
 * starts Origin Lock on every request, even when it has been deactivated
 * without its own deactivation step (by another plugin, a database edit or
 * a host's tools). WordPress has no Deactivate button for must-use plugins.
 *
 * A manager deactivating the plugin on purpose removes the loader, so
 * turning the plugin off always works for the people allowed to.
 *
 * @package Pixelated\OriginLock
 */

namespace Pixelated\OriginLock;

use Pixelated\OriginLock\Errors\OriginLockException;

/**
 * Writes, checks and removes the loader file.
 */
final class MuLoader {

	public const FILE = 'pixelated-origin-lock-loader.php';

	/**
	 * Marks the file as ours, so only our own file is ever removed.
	 */
	private const MARKER = 'Managed by Pixelated Origin Lock for Cloudflare';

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
	 * Whether the setting is on.
	 */
	public static function enabled(): bool {
		return (bool) Settings::get( 'mu_loader' );
	}

	/**
	 * Whether our loader file is in place.
	 */
	public static function installed(): bool {
		return is_readable( self::path() ) && false !== strpos( (string) file_get_contents( self::path() ), self::MARKER ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Local file.
	}

	/**
	 * Whether the installed file is the one this version would write.
	 */
	public static function current(): bool {
		return is_readable( self::path() ) && file_get_contents( self::path() ) === self::contents(); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Local file.
	}

	/**
	 * Whether this request was started by the loader.
	 */
	public static function loaded_by_loader(): bool {
		return defined( 'PXOL_MU_LOADER' ) && PXOL_MU_LOADER;
	}

	/**
	 * The loader's code. It names the plugin's main file relative to the
	 * plugins folder, so moving the site keeps it working; if the plugin's
	 * files are missing it does nothing.
	 */
	public static function contents(): string {
		$relative = plugin_basename( PLUGIN_FILE );
		return '<?php
/**
 * Plugin Name: Origin Lock for Cloudflare (keeps it running)
 * Description: Starts Pixelated Origin Lock for Cloudflare even if it is deactivated. Turn this off in Origin Lock > Settings > Access. ' . self::MARKER . '; do not edit, the plugin rewrites this file.
 * Version: ' . VERSION . '
 */

defined( \'ABSPATH\' ) || exit;

$pxol_loader_file = WP_PLUGIN_DIR . \'/' . str_replace( "'", '', $relative ) . '\';
if ( is_readable( $pxol_loader_file ) ) {
	define( \'PXOL_MU_LOADER\', true );
	wp_register_plugin_realpath( $pxol_loader_file );
	require_once $pxol_loader_file;
}
unset( $pxol_loader_file );
';
	}

	/**
	 * Write the loader, creating the folder if needed, and read it back.
	 *
	 * @throws OriginLockException When the folder or file cannot be written.
	 */
	public static function install(): void {
		$dir = self::dir();
		if ( ! is_dir( $dir ) && ! wp_mkdir_p( $dir ) ) {
			throw new OriginLockException( 'mu_dir_not_writable', array( 'dir' => $dir ) );
		}
		if ( ! wp_is_writable( $dir ) ) {
			throw new OriginLockException( 'mu_dir_not_writable', array( 'dir' => $dir ) );
		}
		$temp = $dir . '/.' . self::FILE . '.' . wp_generate_password( 8, false ) . '.tmp';
		// phpcs:disable WordPress.WP.AlternativeFunctions -- Direct, atomic write of a local file.
		$ok = false !== file_put_contents( $temp, self::contents() ) && rename( $temp, self::path() );
		if ( file_exists( $temp ) ) {
			wp_delete_file( $temp );
		}
		// phpcs:enable
		clearstatcache();
		if ( ! $ok || ! self::current() ) {
			throw new OriginLockException( 'mu_write_failed', array( 'file' => self::path() ) );
		}
		Logger::log( Logger::INFO, Logger::CH_SETUP, 'Must-use loader written, so Origin Lock keeps running even if it is deactivated.', array( 'file' => self::path() ) );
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
		Logger::log( Logger::INFO, Logger::CH_SETUP, 'Must-use loader removed.', array( 'file' => self::path() ) );
		return true;
	}

	/**
	 * Turn the setting on or off and write or remove the file to match.
	 *
	 * @param bool $on Whether to keep the plugin running.
	 * @throws OriginLockException When the file cannot be written or removed.
	 */
	public static function set( bool $on ): void {
		if ( $on ) {
			self::install();
		} else {
			self::remove();
		}
		Settings::update( array( 'mu_loader' => $on ) );
		Notices::remove( 'mu_loader_write_failed' );
	}

	/**
	 * Admin page loads: put the loader back (or bring it up to date) while
	 * the setting is on, and warn when the plugin is only running because
	 * of the loader.
	 */
	public static function maintain(): void {
		if ( self::enabled() && ! self::current() ) {
			$was_there = self::installed();
			try {
				self::install();
				Notices::remove( 'mu_loader_write_failed' );
				if ( ! $was_there ) {
					Logger::log( Logger::WARNING, Logger::CH_SETUP, 'The must-use loader was missing and has been put back.' );
				}
			} catch ( OriginLockException $e ) {
				if ( ! isset( Notices::all()['mu_loader_write_failed'] ) ) {
					Notices::add( 'mu_loader_write_failed', $e->context() );
				}
			}
		}

		if ( ! function_exists( 'is_plugin_active' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}
		if ( self::loaded_by_loader() && ! is_plugin_active( plugin_basename( PLUGIN_FILE ) ) ) {
			if ( ! isset( Notices::all()['mu_loader_running_inactive'] ) ) {
				Logger::log( Logger::WARNING, Logger::CH_SETUP, 'Origin Lock was deactivated without its own deactivation step, so the must-use loader is keeping it running.' );
				Notices::add( 'mu_loader_running_inactive' );
			}
		} elseif ( isset( Notices::all()['mu_loader_running_inactive'] ) ) {
			Notices::remove( 'mu_loader_running_inactive' );
		}
	}
}
