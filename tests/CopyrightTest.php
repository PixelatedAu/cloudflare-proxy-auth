<?php
/**
 * Copyright notices.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock\Tests;

use Pixelated\OriginLock\Admin\Admin;

/**
 * Every source file names the owner; the plugin's pages show it in the footer.
 */
class CopyrightTest extends TestCase {

	/**
	 * Each PHP, JS, CSS and shell file in the plugin carries the notice.
	 */
	public function test_every_source_file_has_the_notice() {
		$root  = dirname( __DIR__ );
		$files = array_merge(
			glob( $root . '/*.php' ),
			glob( $root . '/includes/*.php' ),
			glob( $root . '/includes/*/*.php' ),
			glob( $root . '/includes/*/*/*.php' ),
			glob( $root . '/assets/*/*.{js,css}', GLOB_BRACE ),
			glob( $root . '/bin/*.sh' )
		);
		$this->assertGreaterThan( 40, count( $files ) );
		foreach ( $files as $file ) {
			$contents = (string) file_get_contents( $file );
			$name     = str_replace( $root . '/', '', $file );
			$this->assertStringContainsString( '2026 Pixelated (https://pixelated.com.au', $contents, $name );
			$this->assertStringContainsString( '63 404 386 031', $contents, $name );
		}
		$this->assertStringContainsString( 'GNU General Public License', (string) file_get_contents( $root . '/pixelated-origin-lock.php' ) );
		$this->assertStringContainsString( 'Pixelated (https://pixelated.com.au), Australian Business Number (ABN) 63 404 386 031', (string) file_get_contents( $root . '/readme.txt' ) );
	}

	/**
	 * The footer line only appears on Origin Lock's pages.
	 */
	public function test_footer_text() {
		set_current_screen( 'dashboard' );
		$this->assertSame( 'WordPress text', Admin::footer_text( 'WordPress text' ) );
		set_current_screen( 'toplevel_page_pxol' );
		$footer = Admin::footer_text( 'WordPress text' );
		$this->assertStringContainsString( 'Copyright © 2026', $footer );
		$this->assertStringContainsString( '>Pixelated</a>', $footer );
		$this->assertStringContainsString( 'GNU General Public License', $footer );
		set_current_screen( 'front' );
	}
}
