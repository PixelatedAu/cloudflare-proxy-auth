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
	 * Ways other tools change the layout of the file without changing the rules.
	 *
	 * @return array<string, array{callable}>
	 */
	public static function layouts(): array {
		$each = static fn( callable $line ) => static fn( string $t ) => implode( "\n", array_map( $line, explode( "\n", $t ) ) );
		return array(
			'indentation removed (AIOS)' => array( $each( 'ltrim' ) ),
			'spaces for tabs'            => array( static fn( string $t ) => str_replace( "\t", '    ', $t ) ),
			'everything indented'        => array( $each( static fn( $l ) => "\t" . $l ) ),
			'trailing spaces'            => array( $each( static fn( $l ) => $l . ' ' ) ),
			'blank lines added'          => array( static fn( string $t ) => str_replace( "\n", "\n\n", $t ) ),
			'blank lines removed'        => array( static fn( string $t ) => (string) preg_replace( "/\n+/", "\n", $t ) ),
			'Windows line endings'       => array( static fn( string $t ) => str_replace( "\n", "\r\n", $t ) ),
			'no final newline'           => array( 'rtrim' ),
		);
	}

	/**
	 * A new layout is not a change, and the block can still be read and removed.
	 *
	 * @dataProvider layouts
	 * @param callable $layout Changes the layout.
	 */
	public function test_layout_is_not_a_change( callable $layout ): void {
		$block = Rules::htaccess_ip( array( '104.16.0.0/13' ), array( '2606:4700::/32' ), array( '192.0.2.1' ) );
		$other = "# BEGIN WordPress\nRewriteEngine On\n# END WordPress\n";
		$file  = $layout( Htaccess::insert( $other, Htaccess::stamp( $block ) ) );
		$this->assertTrue( Htaccess::contains_rules( $file, $block ) );
		$this->assertTrue( Htaccess::has_block( $file ) );
		$this->assertNotNull( Htaccess::current_block( $file ) );
		$this->assertNotSame( '', Htaccess::last_updated( $file ) );
		$this->assertStringNotContainsString( 'force all traffic', Htaccess::strip( $file ) );
		$this->assertStringNotContainsString( 'Require', Htaccess::strip( $file ) );
		$this->assertStringContainsString( '# BEGIN WordPress', Htaccess::strip( $file ) );
		$this->assertStringContainsString( '# END WordPress', Htaccess::strip( $file ) );

		// The same layout with a real change in it is still caught.
		foreach ( array(
			array( '192.0.2.1', '192.0.2.2' ),
			array( 'Require ip 104', 'Require all granted' . "\n" . 'Require ip 104' ),
			array( 'Require ip 104', '#Require ip 104' ),
			array( 'Require ip 104', "# note \\\nRequire ip 104" ),
			array( 'Require ip 104', "# note\rRequire ip 104" ), // Apache does not end a line here.
		) as $change ) {
			$tampered = str_replace( $change[0], $change[1], $file );
			$this->assertNotSame( $file, $tampered );
			$this->assertFalse( Htaccess::contains_rules( $tampered, $block ), $change[1] );
		}
	}

	/**
	 * Removing never claims success while rules without an end are left.
	 */
	public function test_a_block_without_its_end_is_reported(): void {
		$block = Rules::htaccess_ip( array( '104.16.0.0/13' ), array(), array() );
		file_put_contents( Htaccess::path(), str_replace( '# END ', '# ', $block ) . "\n# BEGIN WordPress\n" );
		$before = file_get_contents( Htaccess::path() );
		try {
			Htaccess::remove_block();
			$this->fail( 'Expected an error.' );
		} catch ( \Pixelated\OriginLock\Errors\OriginLockException $e ) {
			$this->assertSame( 'htaccess_block_incomplete', $e->error_code() );
		}
		$this->assertSame( $before, file_get_contents( Htaccess::path() ), 'Nothing is guessed at.' );
	}
}
