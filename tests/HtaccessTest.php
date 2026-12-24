<?php
/**
 * .htaccess editing.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock\Tests;

use Pixelated\OriginLock\Htaccess;
use Pixelated\OriginLock\Rules;

/**
 * Htaccess tests.
 */
class HtaccessTest extends TestCase {

	private const WP_BLOCK = "# BEGIN WordPress\nRewriteEngine On\nRewriteRule . /index.php [L]\n# END WordPress\n";

	/**
	 * A sample block.
	 *
	 * @param string $key Key.
	 */
	private function block( string $key = 'Key1' ): string {
		return Rules::htaccess_key( 'X-Origin-Auth', array( $key ), array() );
	}

	/**
	 * The block goes first, and replacing it does not duplicate it.
	 */
	public function test_insert_at_top_and_replace() {
		file_put_contents( Htaccess::path(), self::WP_BLOCK );
		Htaccess::write_block( $this->block() );
		$contents = file_get_contents( Htaccess::path() );
		$this->assertStringStartsWith( '# BEGIN force all traffic through Cloudflare', $contents );
		$this->assertStringContainsString( self::WP_BLOCK, $contents );

		Htaccess::write_block( $this->block( 'Key2' ) );
		$contents = file_get_contents( Htaccess::path() );
		$this->assertSame( 1, substr_count( $contents, '# BEGIN force all traffic through Cloudflare' ) );
		$this->assertStringContainsString( 'Key2', $contents );
		$this->assertStringNotContainsString( 'Key1', $contents );
	}

	/**
	 * Removing the block leaves the rest exactly as it was.
	 */
	public function test_remove_block_restores_original() {
		file_put_contents( Htaccess::path(), self::WP_BLOCK );
		Htaccess::write_block( $this->block() );
		$this->assertTrue( Htaccess::remove_block() );
		$this->assertSame( self::WP_BLOCK, file_get_contents( Htaccess::path() ) );
		$this->assertFalse( Htaccess::remove_block() );
	}

	/**
	 * A missing file is created, and the backup restores "no file" correctly.
	 */
	public function test_missing_file_and_backup() {
		$this->assertFileDoesNotExist( Htaccess::path() );
		Htaccess::write_block( $this->block() );
		$this->assertFileExists( Htaccess::path() );
		$backup = Htaccess::backup();
		$this->assertFalse( $backup['existed'] );
		Htaccess::restore_backup();
		$this->assertFalse( Htaccess::has_block( (string) file_get_contents( Htaccess::path() ) ) );
	}

	/**
	 * Restore puts back the previous contents.
	 */
	public function test_restore_backup() {
		file_put_contents( Htaccess::path(), self::WP_BLOCK );
		Htaccess::write_block( $this->block() );
		Htaccess::restore_backup();
		$this->assertSame( self::WP_BLOCK, file_get_contents( Htaccess::path() ) );
	}

	/**
	 * Lines that can undo IP restrictions are reported.
	 */
	public function test_conflicts() {
		$contents = $this->block() . "\n<Files x>\nRequire all granted\n</Files>\n" . self::WP_BLOCK;
		$this->assertSame( array( 'Require all granted' ), Htaccess::conflicts( $contents ) );
		$this->assertSame( array(), Htaccess::conflicts( self::WP_BLOCK ) );
	}

	/**
	 * Permissions are relaxed to write and then put back.
	 */
	public function test_read_only_file_is_written_and_permissions_restored() {
		file_put_contents( Htaccess::path(), self::WP_BLOCK );
		chmod( Htaccess::path(), 0444 );
		Htaccess::write_block( $this->block() );
		clearstatcache();
		$this->assertSame( '444', substr( sprintf( '%o', fileperms( Htaccess::path() ) ), -3 ) );
		$this->assertTrue( Htaccess::has_block( file_get_contents( Htaccess::path() ) ) );
	}

	/**
	 * Lines without their indentation (as All-In-One Security leaves them) are the same rules.
	 */
	public function test_indentation_is_not_a_change(): void {
		$block    = "# BEGIN x\n<IfModule a>\n\t<RequireAny>\n\t\tRequire ip 192.0.2.1\n\t</RequireAny>\n</IfModule>\n# END x";
		$stripped = str_replace( "\t", '', $block );
		$this->assertNotSame( $block, $stripped );
		$this->assertTrue( Htaccess::contains_rules( "Options -Indexes\n" . $stripped . "\n", $block ) );
		$this->assertFalse( Htaccess::contains_rules( str_replace( '# BEGIN', '  # BEGIN', $stripped ), $block ), 'An indented marker could not be removed again.' );
		$this->assertFalse( Htaccess::contains_rules( str_replace( '192.0.2.1', '192.0.2.2', $stripped ), $block ) );
		$this->assertFalse( Htaccess::contains_rules( str_replace( "Require ip 192.0.2.1\n", '', $stripped ), $block ) );
	}
}
