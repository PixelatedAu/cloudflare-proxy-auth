<?php
/**
 * Pausing, deactivation choices, uninstall checks and .htaccess timestamps.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock\Tests;

use Pixelated\OriginLock\Cloudflare\ApiClient;
use Pixelated\OriginLock\Configurator;
use Pixelated\OriginLock\Errors\OriginLockException;
use Pixelated\OriginLock\Htaccess;
use Pixelated\OriginLock\KeyManager;
use Pixelated\OriginLock\Lifecycle;
use Pixelated\OriginLock\Notices;
use Pixelated\OriginLock\Pause;
use Pixelated\OriginLock\Rules;
use Pixelated\OriginLock\Scheduler;
use Pixelated\OriginLock\Settings;
use Pixelated\OriginLock\Uninstaller;

/**
 * Pause and uninstall tests.
 */
class PauseUninstallTest extends TestCase {

	/**
	 * Clean request flags.
	 */
	public function tear_down(): void {
		unset( $_GET['pxol_on_deactivate'], $_REQUEST[ Uninstaller::ACK ] );
		set_current_screen( 'front' );
		parent::tear_down();
	}

	/**
	 * Enforce with the .htaccess layer and a written block.
	 */
	private function enforce_htaccess(): void {
		KeyManager::create_pending();
		KeyManager::promote_pending( 'test' );
		Settings::update(
			array(
				'mode'  => Settings::MODE_ENFORCE,
				'layer' => Settings::LAYER_HTACCESS,
			)
		);
		file_put_contents( Htaccess::path(), "# BEGIN WordPress\n# END WordPress\n" );
		Configurator::refresh_htaccess();
	}

	/**
	 * Read the test .htaccess.
	 */
	private function file(): string {
		clearstatcache();
		return file_exists( Htaccess::path() ) ? (string) file_get_contents( Htaccess::path() ) : '';
	}

	/**
	 * The written block carries an ISO 8601 "Last updated" line in site time, kept when nothing changes.
	 */
	public function test_last_updated_stamp() {
		update_option( 'timezone_string', 'Australia/Sydney' );
		$this->enforce_htaccess();
		$stamp = Htaccess::last_updated( $this->file() );
		$this->assertMatchesRegularExpression( '/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\+1[01]:00$/', $stamp );

		$lines = explode( "\n", $this->file() );
		$this->assertSame( '# BEGIN ' . Rules::MARKER, $lines[0] );
		$this->assertSame( Rules::GENERATED_BY, $lines[1] );
		$this->assertSame( Htaccess::STAMP_PREFIX . $stamp, $lines[2] );

		// Unchanged rules are not rewritten, so the time stays put.
		$before = $this->file();
		Configurator::refresh_htaccess();
		$this->assertSame( $before, $this->file() );

		// The hourly check does not treat the timestamp as an edit.
		Scheduler::repair_htaccess();
		$this->assertArrayNotHasKey( 'htaccess_repaired', Notices::all() );
		$this->assertTrue( Htaccess::contains_rules( $this->file(), Configurator::block( Settings::all() ) ) );
	}

	/**
	 * Another plugin changing the layout causes no repair, notice or email, and one log entry.
	 */
	public function test_reformatted_rules_are_left_alone() {
		$this->enforce_htaccess();
		$tidied = (string) preg_replace( '/^\t+/m', '', $this->file() );
		$this->assertNotSame( $this->file(), $tidied );
		file_put_contents( Htaccess::path(), $tidied );
		reset_phpmailer_instance();
		Scheduler::repair_htaccess();
		Scheduler::repair_htaccess();
		Configurator::refresh_htaccess();
		$this->assertSame( $tidied, $this->file() );
		$this->assertArrayNotHasKey( 'htaccess_repaired', Notices::all() );
		$this->assertFalse( tests_retrieve_phpmailer_instance()->get_sent() );
		$this->assertSame( 1, (int) \Pixelated\OriginLock\Logger::query( array( 'search' => 'changed the spacing' ) )['total'] );

		file_put_contents( Htaccess::path(), str_replace( 'Rewrite', '#Rewrite', str_replace( 'Require', '#Require', $tidied ) ) );
		Scheduler::repair_htaccess();
		$this->assertArrayHasKey( 'htaccess_repaired', Notices::all() );
	}

	/**
	 * Pausing removes the rules, stops repairs, and resuming puts them back.
	 */
	public function test_pause_and_resume() {
		$this->enforce_htaccess();
		Pause::start( 30 );
		$this->assertTrue( Pause::active() );
		$this->assertFalse( Htaccess::has_block( $this->file() ) );
		$this->assertNotFalse( wp_next_scheduled( Pause::HOOK ) );
		$this->assertArrayHasKey( 'protection_paused', Notices::all() );

		Scheduler::repair_htaccess();
		Configurator::refresh_htaccess();
		$this->assertFalse( Htaccess::has_block( $this->file() ), 'No repair while paused' );

		Pause::resume( 'test' );
		$this->assertFalse( Pause::active() );
		$this->assertTrue( Htaccess::has_block( $this->file() ) );
		$this->assertFalse( wp_next_scheduled( Pause::HOOK ) );
		$this->assertArrayNotHasKey( 'protection_paused', Notices::all() );
	}

	/**
	 * A timed pause ends by itself; an indefinite one does not.
	 */
	public function test_pause_expiry() {
		$this->enforce_htaccess();
		Pause::start( 10 );
		Settings::update( array( 'paused_until' => time() - 5 ) );
		$this->assertFalse( Pause::active() );
		Pause::maybe_expire();
		$this->assertTrue( Htaccess::has_block( $this->file() ) );
		$this->assertSame( 0, (int) Settings::get( 'paused_until' ) );

		Pause::start( 0 );
		$this->assertSame( Pause::INDEFINITE, Pause::until() );
		Pause::maybe_expire();
		$this->assertTrue( Pause::active() );
		$this->assertFalse( wp_next_scheduled( Pause::HOOK ) );
	}

	/**
	 * Only blocking can be paused; changing mode ends a pause.
	 */
	public function test_pause_needs_enforce_and_mode_change_clears() {
		Settings::update( array( 'mode' => Settings::MODE_MONITOR ) );
		try {
			Pause::start( 10 );
			$this->fail( 'Expected an exception' );
		} catch ( OriginLockException $e ) {
			$this->assertSame( 'pause_not_enforcing', $e->error_code() );
		}

		$this->enforce_htaccess();
		Pause::start( 60 );
		Configurator::disable();
		$this->assertFalse( Pause::active() );
		$this->assertSame( Settings::MODE_OFF, Settings::get( 'mode' ) );
	}

	/**
	 * Deactivation keeps the rules when asked to, and removes them by default.
	 */
	public function test_deactivate_keep_or_remove() {
		$this->enforce_htaccess();
		$_GET['pxol_on_deactivate'] = 'keep';
		Lifecycle::deactivate();
		$this->assertTrue( Htaccess::has_block( $this->file() ) );

		unset( $_GET['pxol_on_deactivate'] );
		Settings::update( array( 'on_deactivate' => Settings::ON_DEACTIVATE_KEEP ) );
		Lifecycle::deactivate();
		$this->assertTrue( Htaccess::has_block( $this->file() ), 'Saved default is used' );

		$_GET['pxol_on_deactivate'] = 'remove';
		Lifecycle::deactivate();
		$this->assertFalse( Htaccess::has_block( $this->file() ) );
	}

	/**
	 * People who cannot manage the plugin cannot deactivate it from the admin.
	 */
	public function test_deactivate_requires_access() {
		$manager = self::factory()->user->create( array( 'role' => 'administrator' ) );
		$other   = self::factory()->user->create( array( 'role' => 'administrator' ) );
		Settings::update( array( 'access_users' => array( $manager ) ) );
		wp_set_current_user( $other );
		set_current_screen( 'plugins' );

		$this->expectException( \WPDieException::class );
		Lifecycle::deactivate();
	}

	/**
	 * A manual key means the Cloudflare rule has to be removed by hand, so deletion stops.
	 */
	public function test_uninstall_stops_for_manual_cloudflare_rule() {
		KeyManager::create_pending();
		KeyManager::promote_pending( 'test' );
		$check = Uninstaller::check();
		$this->assertCount( 1, $check['manual'] );
		$this->assertStringContainsString( 'X-Origin-Auth', $check['manual'][0]['text'] );

		try {
			Uninstaller::run();
			$this->fail( 'Expected the uninstall to stop' );
		} catch ( \WPDieException $e ) {
			$this->assertStringContainsString( 'I have done these steps', $e->getMessage() );
			$this->assertStringContainsString( Uninstaller::ACK, $e->getMessage() );
		}
		$this->assertTrue( KeyManager::has_key(), 'Nothing was deleted' );

		$_REQUEST[ Uninstaller::ACK ] = '1';
		Uninstaller::run();
		$this->assertFalse( get_option( Settings::OPTION ) );
	}

	/**
	 * Automatic keys: the API token always has to be deleted by hand; the rule too if Cloudflare cannot be reached.
	 */
	public function test_uninstall_steps_for_api_mode() {
		ApiClient::store_token( 'Tok_' . str_repeat( 'q', 36 ) );
		Settings::update(
			array(
				'key_source' => Settings::KEY_SOURCE_API,
				'cf_zone_id' => str_repeat( 'a', 32 ),
			)
		);

		// Cloudflare unreachable (default mock: no network).
		$check = Uninstaller::check();
		$this->assertCount( 2, $check['manual'] );
		$this->assertStringContainsString( 'Transform Rules', $check['manual'][0]['text'] );
		$this->assertStringContainsString( 'API Tokens', $check['manual'][1]['text'] );

		// Cloudflare reachable: the rule is removed automatically, the token still by hand.
		$this->mock_http(
			static function () {
				return self::cf_ok(
					array(
						'id'    => 'rs1',
						'rules' => array(
							array(
								'id'  => 'r1',
								'ref' => 'pxol_origin_auth',
							),
						),
					)
				);
			}
		);
		$check = Uninstaller::check();
		$this->assertCount( 1, $check['manual'] );
		$this->assertStringContainsString( 'API Tokens', $check['manual'][0]['text'] );
		$this->assertStringContainsString( 'Cloudflare', implode( ' ', $check['automatic'] ) );
	}

	/**
	 * Nothing to do by hand: deletion goes ahead without a prompt.
	 */
	public function test_uninstall_without_manual_steps() {
		Settings::update( array( 'method' => Settings::METHOD_IP ) );
		$this->assertSame( array(), Uninstaller::check()['manual'] );
		Uninstaller::run();
		$this->assertFalse( get_option( Settings::OPTION ) );
	}

	/**
	 * Only managers may delete the plugin.
	 */
	public function test_uninstall_requires_access() {
		$manager = self::factory()->user->create( array( 'role' => 'administrator' ) );
		$other   = self::factory()->user->create( array( 'role' => 'administrator' ) );
		Settings::update( array( 'access_users' => array( $manager ) ) );
		wp_set_current_user( $other );
		$this->assertFalse( Uninstaller::user_may_uninstall() );
		wp_set_current_user( $manager );
		$this->assertTrue( Uninstaller::user_may_uninstall() );
	}
}
