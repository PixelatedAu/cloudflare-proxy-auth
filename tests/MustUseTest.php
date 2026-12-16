<?php
/**
 * Installing as a must-use plugin and moving back.
 *
 * @package Pixelated\OriginLock
 */

namespace Pixelated\OriginLock\Tests;

use Pixelated\OriginLock\Errors\OriginLockException;
use Pixelated\OriginLock\MustUse;
use Pixelated\OriginLock\Notices;
use Pixelated\OriginLock\Settings;

/**
 * Must-use install tests. Everything happens in temporary folders.
 */
class MustUseTest extends TestCase {

	/**
	 * Work queued for the end of the request.
	 *
	 * @var callable[]
	 */
	private array $later = array();

	/**
	 * Plugins named in activation calls.
	 *
	 * @var string[]
	 */
	private array $activated = array();

	/**
	 * A fake copy of the plugin in a temporary Plugins folder.
	 */
	public function set_up(): void {
		parent::set_up();
		MustUse::$plugins_dir_override = sys_get_temp_dir() . '/pxol-plugins-' . wp_generate_password( 8, false );
		MustUse::$source_override      = MustUse::$plugins_dir_override . '/pixelated-origin-lock';
		self::make_copy( MustUse::$source_override, '0.6.0' );
		MustUse::$later     = function ( callable $task ) {
			$this->later[] = $task;
		};
		MustUse::$activator = function ( string $basename ) {
			$this->activated[] = $basename;
			return null;
		};
	}

	/**
	 * Write a minimal copy of the plugin.
	 *
	 * @param string $dir     Folder.
	 * @param string $version Version.
	 */
	private static function make_copy( string $dir, string $version ): void {
		wp_mkdir_p( $dir . '/includes/Admin' );
		file_put_contents( $dir . '/pixelated-origin-lock.php', "<?php\n/**\n * Plugin Name: Pixelated Origin Lock for Cloudflare\n * Version: {$version}\n * Text Domain: pixelated-origin-lock\n */\n" );
		file_put_contents( $dir . '/includes/Admin/View.php', "<?php\n// View.\n" );
		file_put_contents( $dir . '/readme.txt', str_repeat( 'x', 2000 ) );
	}

	/**
	 * Run the work queued for the end of the request.
	 */
	private function finish_request(): void {
		foreach ( $this->later as $task ) {
			$task();
		}
		$this->later = array();
	}

	/**
	 * Move in, then back: the folder goes with it, the loader is written and
	 * removed, and the old folder is only deleted at the end of the request.
	 */
	public function test_move_in_and_back() {
		MustUse::move_to_mu();
		$this->assertFileExists( MustUse::mu_copy() . '/includes/Admin/View.php' );
		$this->assertSame( MustUse::loader_contents(), file_get_contents( MustUse::loader_path() ) );
		$lint = shell_exec( 'php -l ' . escapeshellarg( MustUse::loader_path() ) . ' 2>&1' );
		$this->assertStringContainsString( 'No syntax errors', (string) $lint );
		$this->assertStringContainsString( "__DIR__ . '/pixelated-origin-lock/pixelated-origin-lock.php'", MustUse::loader_contents() );
		$this->assertFileExists( MustUse::$source_override . '/pixelated-origin-lock.php', 'Still there while this request runs' );
		$this->finish_request();
		$this->assertDirectoryDoesNotExist( MustUse::$source_override );

		MustUse::$active_override = true;
		MustUse::move_to_plugins();
		$this->assertFileExists( MustUse::plugins_copy() . '/includes/Admin/View.php' );
		$this->assertFileDoesNotExist( MustUse::loader_path() );
		$this->assertSame( array( 'pixelated-origin-lock/pixelated-origin-lock.php' ), $this->activated );
		$this->finish_request();
		$this->assertDirectoryDoesNotExist( MustUse::mu_copy() );
	}

	/**
	 * Moving back uses a copy already in Plugins (an uploaded update).
	 */
	public function test_move_back_uses_uploaded_copy() {
		MustUse::move_to_mu();
		$this->finish_request();
		self::make_copy( MustUse::plugins_copy(), '0.7.0' );
		MustUse::$active_override = true;

		MustUse::maintain();
		$this->assertArrayHasKey( 'mu_duplicate_copy', Notices::all() );
		$this->assertSame( '0.7.0', Notices::all()['mu_duplicate_copy']['context']['version'] );

		MustUse::move_to_plugins();
		$this->assertSame( '0.7.0', MustUse::version_of( MustUse::plugins_copy() ), 'The uploaded copy is kept, not overwritten' );
		$this->assertArrayNotHasKey( 'mu_duplicate_copy', Notices::all() );
	}

	/**
	 * Something else in the way is never overwritten, and nothing is changed.
	 */
	public function test_refuses_to_overwrite() {
		wp_mkdir_p( MustUse::mu_copy() );
		file_put_contents( MustUse::mu_copy() . '/other.php', '<?php' );
		try {
			MustUse::move_to_mu();
			$this->fail( 'Expected an exception' );
		} catch ( OriginLockException $e ) {
			$this->assertSame( 'mu_target_exists', $e->error_code() );
		}
		$this->assertFileExists( MustUse::mu_copy() . '/other.php' );
		$this->assertFileDoesNotExist( MustUse::loader_path() );
		$this->assertFileExists( MustUse::$source_override . '/pixelated-origin-lock.php' );
	}

	/**
	 * A symlinked install is refused (moving would only move the link).
	 */
	public function test_refuses_symlink() {
		$link = MustUse::$plugins_dir_override . '/linked';
		symlink( MustUse::$source_override, $link );
		MustUse::$source_override = $link;
		try {
			MustUse::move_to_mu();
			$this->fail( 'Expected an exception' );
		} catch ( OriginLockException $e ) {
			$this->assertSame( 'mu_symlinked', $e->error_code() );
		}
		$this->assertFileDoesNotExist( MustUse::loader_path() );
	}

	/**
	 * If WordPress will not activate it, it stays a must-use plugin.
	 */
	public function test_activation_failure_rolls_back() {
		MustUse::move_to_mu();
		$this->finish_request();
		MustUse::$active_override = true;
		MustUse::$activator       = static fn() => new \WP_Error( 'plugin_invalid', 'Plugin file does not exist.' );
		try {
			MustUse::move_to_plugins();
			$this->fail( 'Expected an exception' );
		} catch ( OriginLockException $e ) {
			$this->assertSame( 'mu_activate_failed', $e->error_code() );
		}
		$this->assertSame( MustUse::loader_contents(), file_get_contents( MustUse::loader_path() ), 'Loader put back' );
		$this->assertDirectoryDoesNotExist( MustUse::plugins_copy(), 'Copy removed' );
		$this->assertDirectoryExists( MustUse::mu_copy() );
	}

	/**
	 * Not running from mu-plugins: left-over loaders (including 0.5.0's) and
	 * copies there are cleaned up, but never someone else's files.
	 */
	public function test_maintain_cleans_up_leftovers() {
		wp_mkdir_p( MustUse::mu_dir() );
		file_put_contents( MustUse::loader_path(), "<?php\n// Managed by Pixelated Origin Lock for Cloudflare; old loader.\n" );
		self::make_copy( MustUse::mu_copy(), '0.6.0' );
		file_put_contents( MustUse::mu_dir() . '/someone-else.php', '<?php' );
		Notices::add( 'mu_loader_running_inactive' );

		MustUse::maintain();
		$this->assertFileDoesNotExist( MustUse::loader_path() );
		$this->assertDirectoryDoesNotExist( MustUse::mu_copy() );
		$this->assertFileExists( MustUse::mu_dir() . '/someone-else.php' );
		$this->assertArrayNotHasKey( 'mu_loader_running_inactive', Notices::all() );
	}

	/**
	 * Deleting a left-over copy from the Plugins screen while running as a
	 * must-use plugin keeps the settings.
	 */
	public function test_uninstalling_leftover_keeps_settings() {
		Settings::update( array( 'header_name' => 'X-Kept' ) );
		MustUse::$active_override = true;
		\Pixelated\OriginLock\Uninstaller::run();
		$this->assertSame( 'X-Kept', Settings::get( 'header_name' ) );
	}

	/**
	 * The Access tab card matches where the plugin is.
	 */
	public function test_card() {
		$render = static function (): string {
			ob_start();
			\Pixelated\OriginLock\Admin\View::must_use_card();
			return (string) ob_get_clean();
		};
		$html   = $render();
		$this->assertStringContainsString( 'Move to must-use plugins', $html );
		$this->assertStringNotContainsString( 'Recommended', $html );
		Settings::update( array( 'access_roles' => array( 'administrator' ) ) );
		$this->assertStringContainsString( 'Recommended', $render() );

		MustUse::$active_override = true;
		$this->assertStringContainsString( 'Move back to Plugins', $render() );
	}
}
