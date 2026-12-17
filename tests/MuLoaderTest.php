<?php
/**
 * Clean-up of the must-use loader from version 0.5.0.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock\Tests;

use Pixelated\OriginLock\MuLoader;
use Pixelated\OriginLock\Notices;
use Pixelated\OriginLock\Uninstaller;

/**
 * Old loader clean-up tests.
 */
class MuLoaderTest extends TestCase {

	/**
	 * Write a loader as 0.5.0 did (only the marker matters).
	 */
	private function write_old_loader(): void {
		wp_mkdir_p( MuLoader::dir() );
		file_put_contents( MuLoader::path(), "<?php\n/**\n * Plugin Name: Origin Lock for Cloudflare (keeps it running)\n * Description: Managed by Pixelated Origin Lock for Cloudflare; do not edit.\n */\n" );
	}

	/**
	 * Admin page loads remove the old loader and its notices.
	 */
	public function test_cleanup_removes_old_loader() {
		$this->write_old_loader();
		Notices::add( 'mu_loader_running_inactive' );
		Notices::add( 'mu_loader_write_failed' );
		MuLoader::cleanup();
		$this->assertFileDoesNotExist( MuLoader::path() );
		$this->assertArrayNotHasKey( 'mu_loader_running_inactive', Notices::all() );
		$this->assertArrayNotHasKey( 'mu_loader_write_failed', Notices::all() );
		MuLoader::cleanup();
		$this->assertArrayNotHasKey( 'mu_remove_failed', Notices::all() );
	}

	/**
	 * Only our own file is ever removed.
	 */
	public function test_never_removes_someone_elses_file() {
		wp_mkdir_p( MuLoader::dir() );
		file_put_contents( MuLoader::path(), "<?php\n// Someone else's file.\n" );
		MuLoader::cleanup();
		$this->assertFileExists( MuLoader::path() );
	}

	/**
	 * Uninstalling removes a leftover loader too.
	 */
	public function test_uninstall_removes_old_loader() {
		$this->write_old_loader();
		$check = Uninstaller::check();
		$this->assertFileDoesNotExist( MuLoader::path() );
		$this->assertStringContainsString( 'must-use loader', implode( ' ', $check['automatic'] ) );
	}
}
