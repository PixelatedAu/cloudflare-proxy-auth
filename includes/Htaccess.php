<?php
/**
 * Safe .htaccess editing.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock;

use Pixelated\OriginLock\Errors\OriginLockException;
use Pixelated\OriginLock\Server\Environment;
use Pixelated\OriginLock\Support\Store;

/**
 * Reads and writes the plugin's block in .htaccess.
 *
 * The block always goes at the very top of the file, so it runs before
 * WordPress's own rewrite rules. The file is backed up before every change.
 * If it is not writable, permissions are relaxed just long enough to write
 * and then put back.
 */
final class Htaccess {

	public const BACKUP_OPTION = 'pxol_htaccess_backup';

	/**
	 * Start of the timestamp line written into the block.
	 */
	public const STAMP_PREFIX = '# Last updated: ';

	/**
	 * Path override for tests.
	 *
	 * @var string|null
	 */
	public static ?string $path_override = null;

	/**
	 * Full path of the site's .htaccess.
	 */
	public static function path(): string {
		if ( null !== self::$path_override ) {
			return self::$path_override;
		}
		if ( ! function_exists( 'get_home_path' ) ) {
			require_once ABSPATH . 'wp-admin/includes/file.php';
		}
		return get_home_path() . '.htaccess';
	}

	/**
	 * Current state of the file.
	 *
	 * @return array<string, mixed>
	 */
	public static function status(): array {
		$path   = self::path();
		$exists = file_exists( $path );
		clearstatcache( true, $path );
		return array(
			'path'         => $path,
			'exists'       => $exists,
			'writable'     => $exists ? wp_is_writable( $path ) : wp_is_writable( dirname( $path ) ),
			'perms'        => $exists ? substr( sprintf( '%o', fileperms( $path ) ), -4 ) : '',
			'owned_by_php' => $exists && function_exists( 'posix_geteuid' ) ? fileowner( $path ) === posix_geteuid() : null,
			'has_block'    => $exists && self::has_block( (string) file_get_contents( $path ) ), // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Local file.
			'server'       => Environment::server(),
			'supported'    => Environment::supports_htaccess( Environment::server() ),
			'has_backup'   => (bool) self::backup(),
			'php_user'     => Environment::php_user(),
			'conflicts'    => $exists ? self::conflicts( (string) file_get_contents( $path ) ) : array(), // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Local file.
		);
	}

	/**
	 * Write (or replace) the plugin's block at the top of the file.
	 *
	 * @param string $block The full block, including BEGIN/END markers.
	 * @throws OriginLockException When the file cannot be written.
	 */
	public static function write_block( string $block ): void {
		$path     = self::path();
		$original = file_exists( $path ) ? (string) file_get_contents( $path ) : ''; // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Local file.

		// Same rules already at the top: leave the file (and its timestamp) alone.
		$current = self::current_block( $original );
		if ( null !== $current && self::canonical( $current ) === self::canonical( $block ) && self::insert( $original, $current ) === $original ) {
			return;
		}

		$stamped = self::stamp( $block );
		$updated = self::insert( $original, $stamped );
		self::save_backup( $original, file_exists( $path ) );
		self::put( $path, $updated );

		clearstatcache( true, $path );
		$check = (string) file_get_contents( $path ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Local file.
		if ( false === strpos( $check, $stamped ) ) {
			throw new OriginLockException( 'htaccess_verify_failed', array( 'file' => $path ) );
		}
		Logger::log( Logger::INFO, Logger::CH_HTACCESS, 'Wrote the Origin Lock rules to .htaccess.', array( 'file' => $path ) );
	}

	/**
	 * Remove the plugin's block, leaving the rest of the file untouched.
	 *
	 * @return bool Whether a block was removed.
	 * @throws OriginLockException When the file cannot be written, or the block has no end.
	 */
	public static function remove_block(): bool {
		$path = self::path();
		if ( ! file_exists( $path ) ) {
			return false;
		}
		$original = (string) file_get_contents( $path ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Local file.
		if ( ! self::has_block( $original ) ) {
			return false;
		}
		self::save_backup( $original, true );
		$updated = self::strip( $original );
		if ( $updated !== $original ) {
			self::put( $path, $updated );
		}
		if ( self::has_block( $updated ) ) {
			// Its END line is gone, so there is no telling where the rules stop.
			throw new OriginLockException( 'htaccess_block_incomplete', array( 'file' => $path ) );
		}
		Logger::log( Logger::INFO, Logger::CH_HTACCESS, 'Removed the Origin Lock rules from .htaccess.', array( 'file' => $path ) );
		return true;
	}

	/**
	 * Put back the file as it was before the plugin's last change.
	 *
	 * @throws OriginLockException When there is no backup or writing fails.
	 */
	public static function restore_backup(): void {
		$backup = self::backup();
		if ( ! $backup ) {
			throw new OriginLockException( 'htaccess_backup_missing' );
		}
		$path = self::path();
		if ( empty( $backup['existed'] ) && file_exists( $path ) ) {
			self::put( $path, self::strip( (string) file_get_contents( $path ) ) ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Local file.
		} else {
			self::put( $path, (string) $backup['contents'] );
		}
		Logger::log( Logger::NOTICE, Logger::CH_HTACCESS, 'Restored .htaccess from the backup taken before the last change.', array( 'backup_time' => $backup['time'] ) );
	}

	/**
	 * The stored backup.
	 *
	 * @return array{contents: string, time: int, existed: bool}|null
	 */
	public static function backup(): ?array {
		$backup = Store::get( self::BACKUP_OPTION, null );
		return is_array( $backup ) ? $backup : null;
	}

	/**
	 * Insert or replace the block at the top of some contents.
	 *
	 * @param string $contents Existing file contents.
	 * @param string $block    Block.
	 */
	public static function insert( string $contents, string $block ): string {
		$rest = ltrim( self::strip( $contents ), "\r\n" );
		return $block . "\n" . ( '' !== $rest ? "\n" . $rest : '' );
	}

	/**
	 * Add the "Last updated" line (ISO 8601, in the site's time zone) after
	 * the plugin's header comment.
	 *
	 * @param string $block Block without a timestamp.
	 */
	public static function stamp( string $block ): string {
		$line  = self::STAMP_PREFIX . wp_date( 'c' );
		$lines = explode( "\n", self::normalize( $block ) );
		$at    = array_search( Rules::GENERATED_BY, $lines, true );
		array_splice( $lines, false === $at ? 1 : $at + 1, 0, $line );
		return implode( "\n", $lines );
	}

	/**
	 * Text without the "Last updated" line, and with Unix line endings. To
	 * compare rules, use contains_rules().
	 *
	 * @param string $text Block or file contents.
	 */
	public static function normalize( string $text ): string {
		// Windows line endings (from an editor or another tool) are not a change to the rules.
		$text = str_replace( "\r\n", "\n", $text );
		return (string) preg_replace( '/^' . preg_quote( self::STAMP_PREFIX, '/' ) . '.*\R?/m', '', $text );
	}

	/**
	 * The plugin's block as it is in some contents, without the trailing newline.
	 *
	 * @param string $contents File contents.
	 */
	public static function current_block( string $contents ): ?string {
		return preg_match( '/' . self::block_pattern() . '(?=\R|\z)/ims', $contents, $match ) ? $match[0] : null;
	}

	/**
	 * When the block in some contents was last written, as stored in it.
	 *
	 * @param string $contents File contents.
	 */
	public static function last_updated( string $contents ): string {
		$block = (string) self::current_block( $contents );
		return preg_match( '/^[ \t]*' . preg_quote( self::STAMP_PREFIX, '/' ) . '(.+)$/m', $block, $match ) ? trim( $match[1] ) : '';
	}

	/**
	 * What matters in some contents: the lines, without the timestamp and the
	 * layout that Apache ignores (line endings, blank lines, and spaces or
	 * tabs around a line). Other plugins change these when they save the
	 * file: All-In-One Security strips the indentation from every line.
	 *
	 * @param string $text Block or file contents.
	 */
	public static function canonical( string $text ): string {
		$lines = array_map( static fn( string $line ): string => trim( $line, " \t" ), explode( "\n", str_replace( "\r\n", "\n", $text ) ) );
		$lines = array_filter( $lines, static fn( string $line ): bool => '' !== $line && ! str_starts_with( $line, self::STAMP_PREFIX ) );
		return implode( "\n", $lines );
	}

	/**
	 * Whether some contents hold the given rules, whatever their layout.
	 *
	 * @param string $contents File contents.
	 * @param string $block    Expected block.
	 */
	public static function contains_rules( string $contents, string $block ): bool {
		return str_contains( "\n" . self::canonical( $contents ) . "\n", "\n" . self::canonical( $block ) . "\n" );
	}

	/**
	 * Whether some contents hold the given rules in a different layout:
	 * something else has saved the file.
	 *
	 * @param string $contents File contents.
	 * @param string $block    Expected block.
	 */
	public static function reformatted( string $contents, string $block ): bool {
		return self::contains_rules( $contents, $block ) && ! str_contains( self::normalize( $contents ), $block );
	}

	/**
	 * Pattern for the plugin's whole block, markers included. Allows spaces
	 * around the markers: a block that is recognised must also be removable.
	 */
	private static function block_pattern(): string {
		$marker = preg_quote( Rules::MARKER, '/' );
		return '^[ \t]*# BEGIN ' . $marker . '[ \t]*\R.*?^[ \t]*# END ' . $marker . '[ \t]*';
	}

	/**
	 * Remove the block from some contents.
	 *
	 * @param string $contents File contents.
	 */
	public static function strip( string $contents ): string {
		$out = preg_replace( '/' . self::block_pattern() . '(?:\R|\z)/ims', '', $contents );
		return ltrim( null === $out ? $contents : $out, "\r\n" );
	}

	/**
	 * Whether contents include the block.
	 *
	 * @param string $contents File contents.
	 */
	public static function has_block( string $contents ): bool {
		return (bool) preg_match( '/^\s*# BEGIN ' . preg_quote( Rules::MARKER, '/' ) . '\s*$/im', $contents );
	}

	/**
	 * Lines outside the block that can undo an IP restriction.
	 *
	 * @param string $contents File contents.
	 * @return string[]
	 */
	public static function conflicts( string $contents ): array {
		preg_match_all( '/^\s*(Require\s+all\s+granted|Satisfy\s+Any|Allow\s+from\s+all)\s*$/im', self::strip( $contents ), $m );
		return array_values( array_unique( array_map( 'trim', $m[0] ) ) );
	}

	/**
	 * Write the file, relaxing permissions temporarily if needed.
	 *
	 * @param string $path     File path.
	 * @param string $contents New contents.
	 * @throws OriginLockException When the file cannot be written.
	 */
	private static function put( string $path, string $contents ): void {
		$restore = self::ensure_writable( $path );
		try {
			$written = file_put_contents( $path, $contents, LOCK_EX ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents -- .htaccess must be written directly, as WordPress core does.
			if ( false === $written ) {
				$error = error_get_last();
				throw new OriginLockException(
					'htaccess_write_failed',
					array(
						'file'   => $path,
						'detail' => $error['message'] ?? 'unknown',
					)
				);
			}
		} finally {
			if ( null !== $restore ) {
				chmod( $path, $restore ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod -- Putting original permissions back.
				Logger::log( Logger::INFO, Logger::CH_HTACCESS, sprintf( 'Put the .htaccess permissions back to %o.', $restore ) );
			}
		}
	}

	/**
	 * Make the file writable if possible.
	 *
	 * @param string $path File path.
	 * @return int|null Original permissions to restore, or null if nothing changed.
	 * @throws OriginLockException When it cannot be made writable.
	 */
	private static function ensure_writable( string $path ): ?int {
		clearstatcache( true, $path );
		if ( ! file_exists( $path ) ) {
			if ( wp_is_writable( dirname( $path ) ) ) {
				return null;
			}
			throw new OriginLockException( 'htaccess_dir_not_writable', array( 'dir' => dirname( $path ) ) );
		}
		if ( wp_is_writable( $path ) ) {
			return null;
		}

		$original = fileperms( $path ) & 0777;
		// Only the file's owner may change its permissions, so add owner write access.
		if ( @chmod( $path, $original | 0200 ) ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.file_system_operations_chmod -- Expected to fail when not the owner.
			clearstatcache( true, $path );
			if ( wp_is_writable( $path ) ) {
				Logger::log( Logger::INFO, Logger::CH_HTACCESS, sprintf( '.htaccess was read-only (%o); made it writable temporarily.', $original ) );
				return $original;
			}
			chmod( $path, $original ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod -- Undo the attempt.
		}

		throw new OriginLockException(
			'htaccess_not_writable',
			array(
				'file'     => $path,
				'php_user' => Environment::php_user(),
				'perms'    => sprintf( '%o', $original ),
			)
		);
	}

	/**
	 * Save a backup of the contents before a change.
	 *
	 * @param string $contents Contents.
	 * @param bool   $existed  Whether the file existed.
	 */
	private static function save_backup( string $contents, bool $existed ): void {
		Store::set(
			self::BACKUP_OPTION,
			array(
				'contents' => $contents,
				'time'     => time(),
				'existed'  => $existed,
			)
		);
	}
}
