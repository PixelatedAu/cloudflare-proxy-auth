<?php
/**
 * Install as a must-use plugin, and move back to the normal Plugins.
 *
 * WordPress always runs must-use plugins and shows no Deactivate or Delete
 * buttons for them, so other administrators cannot switch Origin Lock off
 * from the Plugins screen. WordPress only loads PHP files at the top of the
 * mu-plugins folder, so the plugin's folder goes into
 * mu-plugins/pixelated-origin-lock/ with a two-line loader next to it.
 *
 * Moving copies first and deletes the old folder at the end of the request,
 * because the code doing the move runs from that folder.
 *
 * @package Pixelated\OriginLock
 */

namespace Pixelated\OriginLock;

use Pixelated\OriginLock\Errors\OriginLockException;

/**
 * Moves the plugin between the Plugins and must-use plugins folders.
 */
final class MustUse {

	/**
	 * Loader file at the top of the must-use plugins folder.
	 */
	public const LOADER = 'pixelated-origin-lock-loader.php';

	/**
	 * Marks files as ours, so only our own loader is ever removed.
	 */
	private const MARKER = 'Managed by Pixelated Origin Lock for Cloudflare';

	/**
	 * Main file name inside the plugin folder.
	 */
	private const MAIN = 'pixelated-origin-lock.php';

	/**
	 * Test overrides.
	 *
	 * @var string|null
	 */
	public static ?string $mu_dir_override = null;

	/**
	 * Test override for the Plugins folder.
	 *
	 * @var string|null
	 */
	public static ?string $plugins_dir_override = null;

	/**
	 * Test override for the folder the running plugin was loaded from.
	 *
	 * @var string|null
	 */
	public static ?string $source_override = null;

	/**
	 * Test override for whether the running plugin is a must-use plugin.
	 *
	 * @var bool|null
	 */
	public static ?bool $active_override = null;

	/**
	 * Runs work after the response (default: at shutdown). Tests replace it.
	 *
	 * @var callable|null
	 */
	public static $later = null;

	/**
	 * Activates a plugin by basename (default: WordPress, silently). Tests replace it.
	 *
	 * @var callable|null
	 */
	public static $activator = null;

	/**
	 * The must-use plugins folder.
	 */
	public static function mu_dir(): string {
		return rtrim( self::$mu_dir_override ?? WPMU_PLUGIN_DIR, '/\\' );
	}

	/**
	 * The Plugins folder.
	 */
	public static function plugins_dir(): string {
		return rtrim( self::$plugins_dir_override ?? WP_PLUGIN_DIR, '/\\' );
	}

	/**
	 * Loader path.
	 */
	public static function loader_path(): string {
		return self::mu_dir() . '/' . self::LOADER;
	}

	/**
	 * Where the plugin's folder goes in mu-plugins.
	 */
	public static function mu_copy(): string {
		return self::mu_dir() . '/' . SLUG;
	}

	/**
	 * Where the plugin's folder goes in Plugins.
	 */
	public static function plugins_copy(): string {
		return self::plugins_dir() . '/' . SLUG;
	}

	/**
	 * Whether the running plugin was loaded as a must-use plugin.
	 */
	public static function active(): bool {
		if ( null !== self::$active_override ) {
			return self::$active_override;
		}
		return 0 === strpos( wp_normalize_path( PLUGIN_FILE ), wp_normalize_path( self::mu_dir() ) . '/' );
	}

	/**
	 * The folder in Plugins the running plugin was loaded from (as WordPress
	 * sees it, which matters when the folder is a symbolic link).
	 */
	private static function source(): string {
		return self::$source_override ?? self::plugins_dir() . '/' . dirname( plugin_basename( PLUGIN_FILE ) );
	}

	/**
	 * Loader code.
	 */
	public static function loader_contents(): string {
		return '<?php
/**
 * Plugin Name: Pixelated Origin Lock for Cloudflare
 * Description: Loads Origin Lock from the pixelated-origin-lock folder next to this file. To move it back to the Plugins screen, use Origin Lock > Settings > Access. ' . self::MARKER . '; do not edit.
 */

defined( \'ABSPATH\' ) || exit;

if ( is_readable( __DIR__ . \'/' . SLUG . '/' . self::MAIN . '\' ) ) {
	require_once __DIR__ . \'/' . SLUG . '/' . self::MAIN . '\';
}
';
	}

	/**
	 * Whether a folder holds a copy of this plugin.
	 *
	 * @param string $dir Folder.
	 */
	public static function is_copy( string $dir ): bool {
		$main = $dir . '/' . self::MAIN;
		if ( ! is_readable( $main ) ) {
			return false;
		}
		return SLUG === get_file_data( $main, array( 'domain' => 'Text Domain' ) )['domain'];
	}

	/**
	 * Version of the copy in a folder.
	 *
	 * @param string $dir Folder.
	 */
	public static function version_of( string $dir ): string {
		return (string) get_file_data( $dir . '/' . self::MAIN, array( 'version' => 'Version' ) )['version'];
	}

	/**
	 * Whether the loader file is ours.
	 */
	private static function loader_is_ours(): bool {
		return is_readable( self::loader_path() ) && false !== strpos( (string) file_get_contents( self::loader_path() ), self::MARKER ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Local file.
	}

	/**
	 * Install as a must-use plugin.
	 *
	 * @throws OriginLockException When it cannot be done; nothing is left half-done.
	 */
	public static function move_to_mu(): void {
		if ( self::active() ) {
			return;
		}
		$source = self::source();
		$target = self::mu_copy();
		if ( is_link( $source ) ) {
			throw new OriginLockException( 'mu_symlinked', array( 'dir' => $source ) );
		}
		if ( ! is_dir( self::mu_dir() ) && ! wp_mkdir_p( self::mu_dir() ) ) {
			throw new OriginLockException( 'mu_dir_not_writable', array( 'dir' => self::mu_dir() ) );
		}
		if ( ! wp_is_writable( self::mu_dir() ) || ! wp_is_writable( dirname( $source ) ) ) {
			throw new OriginLockException( 'mu_dir_not_writable', array( 'dir' => wp_is_writable( self::mu_dir() ) ? dirname( $source ) : self::mu_dir() ) );
		}
		if ( file_exists( $target ) || ( file_exists( self::loader_path() ) && ! self::loader_is_ours() ) ) {
			if ( ! self::is_copy( $target ) || ( file_exists( self::loader_path() ) && ! self::loader_is_ours() ) ) {
				throw new OriginLockException( 'mu_target_exists', array( 'dir' => file_exists( $target ) ? $target : self::loader_path() ) );
			}
			self::delete_tree( $target ); // A copy left over from an earlier move.
		}

		try {
			self::copy_tree( $source, $target );
			self::write_loader();
		} catch ( OriginLockException $e ) {
			self::delete_tree( $target, true );
			if ( self::loader_is_ours() ) {
				wp_delete_file( self::loader_path() );
			}
			throw $e;
		}

		// Silent: the deactivation step would remove the .htaccess rules.
		deactivate_plugins( plugin_basename( PLUGIN_FILE ), true );
		self::later( static fn() => self::delete_tree( $source ) );
		Logger::log( Logger::NOTICE, Logger::CH_SETUP, 'Origin Lock was installed as a must-use plugin.', array( 'by' => wp_get_current_user()->user_login ) );
	}

	/**
	 * Move back to the normal Plugins folder and activate it there. A copy
	 * already in Plugins (for example an uploaded update) is used as it is.
	 *
	 * @throws OriginLockException When it cannot be done; nothing is left half-done.
	 */
	public static function move_to_plugins(): void {
		if ( ! self::active() ) {
			return;
		}
		$target = self::plugins_copy();
		$copied = false;
		if ( file_exists( $target ) ) {
			if ( ! self::is_copy( $target ) ) {
				throw new OriginLockException( 'mu_target_exists', array( 'dir' => $target ) );
			}
		} else {
			if ( ! wp_is_writable( self::plugins_dir() ) ) {
				throw new OriginLockException( 'mu_dir_not_writable', array( 'dir' => self::plugins_dir() ) );
			}
			try {
				self::copy_tree( self::mu_copy(), $target );
			} catch ( OriginLockException $e ) {
				self::delete_tree( $target, true );
				throw $e;
			}
			$copied = true;
		}

		wp_delete_file( self::loader_path() );
		clearstatcache();
		if ( file_exists( self::loader_path() ) ) {
			if ( $copied ) {
				self::delete_tree( $target );
			}
			throw new OriginLockException( 'mu_remove_failed', array( 'file' => self::loader_path() ) );
		}

		$result = call_user_func( self::$activator ?? array( self::class, 'activate' ), SLUG . '/' . self::MAIN );
		if ( is_wp_error( $result ) ) {
			self::write_loader();
			if ( $copied ) {
				self::delete_tree( $target );
			}
			throw new OriginLockException( 'mu_activate_failed', array( 'detail' => $result->get_error_message() ) );
		}

		$mu_copy = self::mu_copy();
		self::later( static fn() => self::delete_tree( $mu_copy ) );
		Notices::remove( 'mu_duplicate_copy' );
		Logger::log(
			Logger::NOTICE,
			Logger::CH_SETUP,
			$copied ? 'Origin Lock was moved back to the Plugins folder.' : 'Origin Lock was moved back to the Plugins folder, using the copy that was already there.',
			array(
				'by'      => wp_get_current_user()->user_login,
				'version' => self::version_of( $target ),
			)
		);
	}

	/**
	 * Activate silently (the plugin is already set up and running).
	 *
	 * @param string $basename Plugin basename.
	 * @return null|\WP_Error
	 */
	public static function activate( string $basename ) {
		if ( ! function_exists( 'activate_plugin' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}
		wp_clean_plugins_cache( false );
		return activate_plugin( $basename, '', false, true );
	}

	/**
	 * Admin page loads: tidy up after a move, remove the loader from 0.5.0,
	 * and point out a second copy in Plugins while running as a must-use plugin.
	 */
	public static function maintain(): void {
		foreach ( array( 'mu_loader_write_failed', 'mu_loader_running_inactive' ) as $old ) {
			Notices::remove( $old );
		}
		if ( ! self::active() ) {
			// Not loaded from mu-plugins: any loader or copy there is left over.
			if ( self::loader_is_ours() ) {
				wp_delete_file( self::loader_path() );
				Logger::log( Logger::INFO, Logger::CH_SETUP, 'Removed a must-use loader that is no longer used.' );
			}
			if ( ! file_exists( self::loader_path() ) && self::is_copy( self::mu_copy() ) ) {
				self::delete_tree( self::mu_copy() );
			}
			return;
		}
		if ( self::is_copy( self::plugins_copy() ) ) {
			if ( ! isset( Notices::all()['mu_duplicate_copy'] ) ) {
				Notices::add(
					'mu_duplicate_copy',
					array(
						'version'         => self::version_of( self::plugins_copy() ),
						'running_version' => VERSION,
					)
				);
			}
		} elseif ( isset( Notices::all()['mu_duplicate_copy'] ) ) {
			Notices::remove( 'mu_duplicate_copy' );
		}
	}

	/**
	 * Write the loader and read it back.
	 *
	 * @throws OriginLockException When it is not saved.
	 */
	private static function write_loader(): void {
		$path = self::loader_path();
		// phpcs:ignore WordPress.WP.AlternativeFunctions -- Local file, written and read back directly.
		if ( false === file_put_contents( $path, self::loader_contents() ) || file_get_contents( $path ) !== self::loader_contents() ) {
			throw new OriginLockException( 'mu_copy_failed', array( 'file' => $path ) );
		}
	}

	/**
	 * Copy a folder and check every file arrived intact.
	 *
	 * @param string $from Source.
	 * @param string $to   Target (must not exist).
	 * @throws OriginLockException When anything is missing or different.
	 */
	private static function copy_tree( string $from, string $to ): void {
		$files = self::files( $from );
		if ( ! isset( $files[ self::MAIN ] ) ) {
			throw new OriginLockException( 'mu_copy_failed', array( 'dir' => $from ) );
		}
		foreach ( $files as $relative => $size ) {
			$dest = $to . '/' . $relative;
			if ( ! wp_mkdir_p( dirname( $dest ) ) || ! copy( $from . '/' . $relative, $dest ) ) {
				throw new OriginLockException( 'mu_copy_failed', array( 'file' => $dest ) );
			}
		}
		clearstatcache();
		if ( self::files( $to ) !== $files ) {
			throw new OriginLockException( 'mu_copy_failed', array( 'dir' => $to ) );
		}
	}

	/**
	 * Every file under a folder (relative path => size), not following links.
	 *
	 * @param string $dir Folder.
	 * @return array<string, int>
	 */
	private static function files( string $dir ): array {
		if ( ! is_dir( $dir ) ) {
			return array();
		}
		$out  = array();
		$iter = new \RecursiveIteratorIterator( new \RecursiveDirectoryIterator( $dir, \FilesystemIterator::SKIP_DOTS ) );
		foreach ( $iter as $file ) {
			if ( $file->isFile() && ! $file->isLink() ) {
				$out[ ltrim( str_replace( '\\', '/', substr( $file->getPathname(), strlen( $dir ) ) ), '/' ) ] = (int) $file->getSize();
			}
		}
		ksort( $out );
		return $out;
	}

	/**
	 * Delete a copy of this plugin. Refuses anything else (unless it is a
	 * folder this move just created), and never follows links.
	 *
	 * @param string $dir     Folder.
	 * @param bool   $created Whether this request created it.
	 */
	private static function delete_tree( string $dir, bool $created = false ): void {
		if ( is_link( $dir ) || ! is_dir( $dir ) || ( ! $created && ! self::is_copy( $dir ) ) ) {
			return;
		}
		$iter = new \RecursiveIteratorIterator( new \RecursiveDirectoryIterator( $dir, \FilesystemIterator::SKIP_DOTS ), \RecursiveIteratorIterator::CHILD_FIRST );
		// phpcs:disable WordPress.WP.AlternativeFunctions -- Removing our own files.
		foreach ( $iter as $file ) {
			if ( $file->isDir() && ! $file->isLink() ) {
				rmdir( $file->getPathname() );
			} else {
				unlink( $file->getPathname() );
			}
		}
		rmdir( $dir );
		// phpcs:enable
	}

	/**
	 * Run something at the end of the request.
	 *
	 * @param callable $task Task.
	 */
	private static function later( callable $task ): void {
		if ( self::$later ) {
			call_user_func( self::$later, $task );
			return;
		}
		register_shutdown_function( $task );
	}
}
