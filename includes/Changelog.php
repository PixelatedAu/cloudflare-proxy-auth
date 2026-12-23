<?php
/**
 * Release notes, read from the changelog in readme.txt, and the "updated"
 * notice shown after a new version is installed.
 *
 * The readme.txt file is the single place release notes are written. An item that
 * starts with bold text (`* **Changed:** ...`) is highlighted as likely to
 * affect people using the plugin; the bold marks are removed for display.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock;

use Pixelated\OriginLock\Support\Store;

/**
 * Parses the changelog and records which version was last seen.
 */
final class Changelog {

	/**
	 * Option holding the last version this site ran.
	 */
	public const OPTION = 'pxol_version';

	/**
	 * Notice shown after an update.
	 */
	public const NOTICE = 'plugin_updated';

	/**
	 * Readme path override (tests).
	 *
	 * @var string|null
	 */
	public static ?string $readme_override = null;

	/**
	 * Parsed releases (cached per request).
	 *
	 * @var array<int, array{version: string, items: array<int, array{text: string, type: string, highlight: bool}>}>|null
	 */
	private static ?array $cache = null;

	/**
	 * Every release, newest first.
	 *
	 * @return array<int, array{version: string, items: array<int, array{text: string, type: string, highlight: bool}>}>
	 */
	public static function releases(): array {
		if ( null === self::$cache ) {
			$file        = self::$readme_override ?? dirname( PLUGIN_FILE ) . '/readme.txt';
			$contents    = is_readable( $file ) ? (string) file_get_contents( $file ) : ''; // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Local file.
			self::$cache = self::parse( $contents );
		}
		return self::$cache;
	}

	/**
	 * Parse the "== Changelog ==" section of a readme.
	 *
	 * @param string $readme readme.txt contents.
	 * @return array<int, array{version: string, items: array<int, array{text: string, type: string, highlight: bool}>}>
	 */
	public static function parse( string $readme ): array {
		$readme = str_replace( "\r\n", "\n", $readme );
		if ( ! preg_match( '/^==\s*Changelog\s*==\s*$(.*?)(?=^==[^=]|\z)/ims', $readme, $section ) ) {
			return array();
		}
		$releases = array();
		$current  = null;
		foreach ( explode( "\n", $section[1] ) as $line ) {
			$line = trim( $line );
			if ( preg_match( '/^=\s*([0-9][0-9A-Za-z.\-]*)\s*=$/', $line, $m ) ) {
				if ( null !== $current ) {
					$releases[] = $current;
				}
				$current = array(
					'version' => $m[1],
					'items'   => array(),
				);
				continue;
			}
			if ( null === $current || ! preg_match( '/^[*\-]\s+(.+)$/', $line, $m ) ) {
				continue;
			}
			$text      = $m[1];
			$highlight = 0 === strpos( $text, '**' );
			$text      = trim( str_replace( '**', '', $text ) );
			$type      = '';
			if ( preg_match( '/^(New|Changed|Fixed|Fix|Removed|Security):\s*(.*)$/', $text, $t ) ) {
				$type = strtolower( 'Fix' === $t[1] ? 'Fixed' : $t[1] );
				$text = ucfirst( $t[2] );
			}
			$current['items'][] = array(
				'text'      => $text,
				'type'      => $type,
				'highlight' => $highlight,
			);
		}
		if ( null !== $current ) {
			$releases[] = $current;
		}
		return $releases;
	}

	/**
	 * Releases newer than a version, up to and including the running one.
	 *
	 * @param string $from Version updated from ('' when unknown: only the running version).
	 * @return array<int, array{version: string, items: array<int, array{text: string, type: string, highlight: bool}>}>
	 */
	public static function since( string $from ): array {
		return array_values(
			array_filter(
				self::releases(),
				static function ( array $release ) use ( $from ): bool {
					if ( version_compare( $release['version'], VERSION, '>' ) ) {
						return false;
					}
					return '' === $from ? version_compare( $release['version'], VERSION, '==' ) : version_compare( $release['version'], $from, '>' );
				}
			)
		);
	}

	/**
	 * Remember the version on a fresh install, so the first admin page load
	 * does not announce an "update".
	 */
	public static function on_activate(): void {
		if ( '' === (string) Store::get( self::OPTION, '' ) && null === Store::get( Settings::OPTION, null ) ) {
			Store::set( self::OPTION, VERSION, true );
		}
	}

	/**
	 * After an update, show the notice with that release's changes. Sites
	 * from before versions were recorded (0.6.x and older) count as updated
	 * from an unknown version.
	 */
	public static function maybe_flag_update(): void {
		$seen = (string) Store::get( self::OPTION, '' );
		if ( VERSION === $seen ) {
			return;
		}
		$upgraded = '' === $seen ? null !== Store::get( Settings::OPTION, null ) : version_compare( VERSION, $seen, '>' );
		Store::set( self::OPTION, VERSION, true );
		if ( ! $upgraded ) {
			return;
		}
		Store::delete( 'pxol_rule_tags' ); // Left by 0.9.1, which read rule tags from Cloudflare.
		Notices::add(
			self::NOTICE,
			array(
				'version' => VERSION,
				'from'    => $seen,
			)
		);
		Logger::log(
			Logger::INFO,
			Logger::CH_SYSTEM,
			'Plugin updated.',
			array(
				'from' => '' === $seen ? 'unknown' : $seen,
				'to'   => VERSION,
			)
		);
	}

	/**
	 * Clear the parsed cache (tests).
	 */
	public static function reset(): void {
		self::$cache = null;
	}
}
