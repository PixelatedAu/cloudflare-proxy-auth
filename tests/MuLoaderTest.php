<?php
/**
 * The optional must-use loader.
 *
 * @package Pixelated\OriginLock
 */

namespace Pixelated\OriginLock\Tests;

use Pixelated\OriginLock\Lifecycle;
use Pixelated\OriginLock\MuLoader;
use Pixelated\OriginLock\Settings;
use Pixelated\OriginLock\Uninstaller;

/**
 * Must-use loader tests.
 */
class MuLoaderTest extends TestCase {

	/**
	 * Turning it on writes a valid loader that points at the plugin; off removes it.
	 */
	public function test_on_and_off() {
		$this->assertFalse( MuLoader::installed() );
		MuLoader::set( true );
		$this->assertTrue( MuLoader::enabled() );
		$this->assertTrue( MuLoader::current() );

		$code = (string) file_get_contents( MuLoader::path() );
		$this->assertStringContainsString( "WP_PLUGIN_DIR . '/" . plugin_basename( \Pixelated\OriginLock\PLUGIN_FILE ) . "'", $code );
		$this->assertStringContainsString( 'require_once', $code );
		$lint = shell_exec( 'php -l ' . escapeshellarg( MuLoader::path() ) . ' 2>&1' );
		$this->assertStringContainsString( 'No syntax errors', (string) $lint );

		MuLoader::set( false );
		$this->assertFalse( MuLoader::enabled() );
		$this->assertFileDoesNotExist( MuLoader::path() );
	}

	/**
	 * Only our own file is ever removed.
	 */
	public function test_never_removes_someone_elses_file() {
		wp_mkdir_p( MuLoader::dir() );
		file_put_contents( MuLoader::path(), "<?php\n// Someone else's file.\n" );
		$this->assertFalse( MuLoader::remove() );
		$this->assertFileExists( MuLoader::path() );
	}

	/**
	 * A folder that cannot be written is explained, and the setting stays off.
	 */
	public function test_unwritable_folder() {
		if ( 0 === posix_geteuid() ) {
			$this->markTestSkipped( 'File permissions are not enforced for root.' );
		}
		wp_mkdir_p( MuLoader::dir() );
		chmod( MuLoader::dir(), 0555 );
		try {
			MuLoader::set( true );
			$this->fail( 'Expected an exception' );
		} catch ( \Pixelated\OriginLock\Errors\OriginLockException $e ) {
			$this->assertSame( 'mu_dir_not_writable', $e->error_code() );
		} finally {
			chmod( MuLoader::dir(), 0755 );
		}
		$this->assertFalse( MuLoader::enabled() );
	}

	/**
	 * While on, a missing or outdated file is put back on admin page loads.
	 */
	public function test_maintain_repairs() {
		MuLoader::set( true );
		unlink( MuLoader::path() );
		MuLoader::maintain();
		$this->assertTrue( MuLoader::current(), 'Missing file put back' );

		file_put_contents( MuLoader::path(), str_replace( 'require_once', 'require', MuLoader::contents() ) );
		MuLoader::maintain();
		$this->assertTrue( MuLoader::current(), 'Outdated file rewritten' );

		Settings::update( array( 'mu_loader' => false ) );
		unlink( MuLoader::path() );
		MuLoader::maintain();
		$this->assertFalse( MuLoader::installed(), 'Nothing written while off' );
	}

	/**
	 * A deliberate deactivation removes the loader but keeps the setting, so
	 * activating again puts it back; uninstalling removes it for good.
	 */
	public function test_deactivate_activate_uninstall() {
		MuLoader::set( true );
		Lifecycle::deactivate();
		$this->assertFalse( MuLoader::installed() );
		$this->assertTrue( MuLoader::enabled() );

		Lifecycle::activate();
		$this->assertTrue( MuLoader::current() );

		$check = Uninstaller::check();
		$this->assertFalse( MuLoader::installed() );
		$this->assertStringContainsString( 'must-use loader', implode( ' ', $check['automatic'] ) );
	}

	/**
	 * The Access tab card offers it, recommended when access is restricted.
	 */
	public function test_card() {
		$render = static function (): string {
			ob_start();
			\Pixelated\OriginLock\Admin\View::mu_loader_card();
			return (string) ob_get_clean();
		};
		$html   = $render();
		$this->assertStringContainsString( 'Turn on', $html );
		$this->assertStringNotContainsString( 'Recommended', $html );

		Settings::update( array( 'access_roles' => array( 'administrator' ) ) );
		$this->assertStringContainsString( 'Recommended', $render() );

		MuLoader::set( true );
		$html = $render();
		$this->assertStringContainsString( 'Turn off', $html );
		$this->assertStringContainsString( MuLoader::path(), $html );
	}
}
