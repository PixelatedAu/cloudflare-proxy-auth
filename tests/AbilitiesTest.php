<?php
/**
 * Abilities API: registration, permissions, and each ability.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock\Tests;

use Pixelated\OriginLock\Abilities;
use Pixelated\OriginLock\Configurator;
use Pixelated\OriginLock\Htaccess;
use Pixelated\OriginLock\KeyManager;
use Pixelated\OriginLock\Logger;
use Pixelated\OriginLock\Pause;
use Pixelated\OriginLock\Settings;

/**
 * Abilities tests.
 */
class AbilitiesTest extends TestCase {

	/**
	 * Skip where WordPress has no Abilities API.
	 */
	public function set_up(): void {
		parent::set_up();
		if ( ! function_exists( 'wp_get_ability' ) ) {
			$this->markTestSkipped( 'The Abilities API needs WordPress 6.9 or later.' );
		}
	}

	/**
	 * Run an ability as an administrator (or as nobody).
	 *
	 * @param string $name  Ability name.
	 * @param mixed  $input Input.
	 * @param bool   $admin Log in as an administrator first.
	 * @return mixed
	 */
	private function run_ability( string $name, $input = null, bool $admin = true ) {
		wp_set_current_user( $admin ? self::factory()->user->create( array( 'role' => 'administrator' ) ) : 0 );
		return wp_get_ability( $name )->execute( $input );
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
	 * All abilities are registered in their category, public, with annotations.
	 */
	public function test_registered() {
		$this->assertTrue( wp_has_ability_category( Abilities::CATEGORY ) );
		foreach ( array( Abilities::GET_STATUS, Abilities::RUN_CHECKS, Abilities::GET_LOG, Abilities::PAUSE, Abilities::RESUME, Abilities::ROTATE_KEY, Abilities::AUTO_UPDATES, Abilities::HTACCESS_DEBUG ) as $name ) {
			$ability = wp_get_ability( $name );
			$this->assertNotNull( $ability, $name );
			$this->assertSame( Abilities::CATEGORY, $ability->get_category() );
			$this->assertTrue( $ability->get_meta_item( 'show_in_rest' ), $name );
			$this->assertTrue( $ability->get_meta_item( 'mcp' )['public'], $name );
		}
		$this->assertTrue( wp_get_ability( Abilities::GET_STATUS )->get_meta_item( 'annotations' )['readonly'] );
		$this->assertTrue( wp_get_ability( Abilities::PAUSE )->get_meta_item( 'annotations' )['destructive'] );
	}

	/**
	 * Only people who can manage the plugin may run them.
	 */
	public function test_permission() {
		$result = $this->run_ability( Abilities::GET_STATUS, null, false );
		$this->assertWPError( $result );

		wp_set_current_user( self::factory()->user->create( array( 'role' => 'editor' ) ) );
		$this->assertWPError( wp_get_ability( Abilities::GET_STATUS )->execute() );
	}

	/**
	 * Status matches the plugin state and passes its own output schema.
	 */
	public function test_status() {
		$status = $this->run_ability( Abilities::GET_STATUS );
		$this->assertIsArray( $status );
		$this->assertFalse( $status['protected'] );
		$this->assertSame( Settings::MODE_OFF, $status['mode'] );
		$this->assertNull( $status['paused_until'] );
		$this->assertNull( $status['connection']['ssl_mode'] );

		$this->enforce_htaccess();
		$status = $this->run_ability( Abilities::RUN_CHECKS );
		$this->assertIsArray( $status );
		$this->assertTrue( $status['protected'], implode( '; ', $status['problems'] ) );
		$this->assertTrue( $status['htaccess_rules'] );
		$this->assertNotNull( $status['connection']['checked'], 'The certificate was checked' );
	}

	/**
	 * Log entries, filtered and limited.
	 */
	public function test_log() {
		Logger::log( Logger::INFO, Logger::CH_KEYS, 'Key one.' );
		Logger::log( Logger::WARNING, Logger::CH_SETUP, 'Setup thing.', array( 'by' => 'someone' ) );
		Logger::log( Logger::INFO, Logger::CH_KEYS, 'Key two.' );

		$all = $this->run_ability( Abilities::GET_LOG );
		$this->assertIsArray( $all );
		$this->assertGreaterThanOrEqual( 3, $all['total'] );

		$keys = $this->run_ability(
			Abilities::GET_LOG,
			array(
				'channel' => Logger::CH_KEYS,
				'limit'   => 1,
			)
		);
		$this->assertSame( 2, $keys['total'] );
		$this->assertCount( 1, $keys['entries'] );
		$this->assertSame( 'Key two.', $keys['entries'][0]['message'], 'Newest first' );

		$setup = $this->run_ability( Abilities::GET_LOG, array( 'search' => 'Setup thing' ) );
		$this->assertSame( 'someone', $setup['entries'][0]['details']['by'] );

		$this->assertWPError( $this->run_ability( Abilities::GET_LOG, array( 'limit' => 500 ) ), 'Input is validated' );
	}

	/**
	 * Pause and resume, and the plugin's own errors come back with fix steps.
	 */
	public function test_pause_and_resume() {
		$off = $this->run_ability( Abilities::PAUSE, array( 'minutes' => 30 ) );
		$this->assertWPError( $off );
		$this->assertSame( 'pxol_pause_not_enforcing', $off->get_error_code() );
		$this->assertNotEmpty( $off->get_error_data()['fix'] );

		$this->enforce_htaccess();
		$this->assertWPError( $this->run_ability( Abilities::PAUSE, array( 'minutes' => 7 ) ), 'Only the offered durations' );

		$paused = $this->run_ability( Abilities::PAUSE, array( 'minutes' => 30 ) );
		$this->assertTrue( $paused['paused'] );
		$this->assertFalse( Htaccess::status()['has_block'] );

		$resumed = $this->run_ability( Abilities::RESUME );
		$this->assertFalse( $resumed['paused'] );
		$this->assertFalse( Pause::active() );
		$this->assertTrue( Htaccess::status()['has_block'] );
	}

	/**
	 * Rotation needs the API; with it, the key changes.
	 */
	public function test_rotate_key() {
		$this->enforce_htaccess();
		$manual = $this->run_ability( Abilities::ROTATE_KEY );
		$this->assertWPError( $manual );
		$this->assertSame( 'pxol_rotate_needs_api', $manual->get_error_code() );

		\Pixelated\OriginLock\Cloudflare\ApiClient::store_token( str_repeat( 'a', 40 ) );
		Settings::update(
			array(
				'key_source'   => Settings::KEY_SOURCE_API,
				'cf_zone_id'   => str_repeat( 'f', 32 ),
				'cf_zone_name' => 'example.org',
			)
		);
		$this->mock_http(
			function ( $url, $args ) {
				if ( 'GET' === $args['method'] ) {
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
				return self::cf_ok( array( 'id' => 'rs1' ) );
			}
		);
		$old    = KeyManager::active();
		$result = $this->run_ability( Abilities::ROTATE_KEY );
		$this->assertIsArray( $result, $result instanceof \WP_Error ? $result->get_error_message() : '' );
		$this->assertNotSame( $old, KeyManager::active() );
		$this->assertNotNull( $result['key']['last_rotated'] );
		$this->assertSame( 'every day', $result['key']['rotates'] );
	}

	/**
	 * Automatic updates can be turned on and off, and show in the status.
	 */
	public function test_set_auto_updates() {
		add_filter( 'automatic_updater_disabled', '__return_false', 99 );
		$status = $this->run_ability( Abilities::AUTO_UPDATES, array( 'enabled' => true ) );
		$this->assertTrue( $status['auto_updates'] );
		$this->assertSame( 'administrators', $status['managed_by'] );
		$status = $this->run_ability( Abilities::AUTO_UPDATES, array( 'enabled' => false ) );
		$this->assertFalse( $status['auto_updates'] );

		add_filter( 'automatic_updater_disabled', '__return_true', 100 );
		$result = $this->run_ability( Abilities::AUTO_UPDATES, array( 'enabled' => true ) );
		$this->assertWPError( $result );
		$this->assertSame( 'pxol_auto_updates_unavailable', $result->get_error_code() );
		$this->assertNull( $this->run_ability( Abilities::GET_STATUS )['auto_updates'] );
	}

	/**
	 * .htaccess debug mode through the ability: only with the .htaccess layer.
	 */
	public function test_set_htaccess_debug() {
		Settings::update( array( 'layer' => Settings::LAYER_PHP ) );
		$result = $this->run_ability( Abilities::HTACCESS_DEBUG, array( 'enabled' => true ) );
		$this->assertWPError( $result );
		$this->assertSame( 'pxol_htaccess_debug_not_used', $result->get_error_code() );

		$this->enforce_htaccess();
		$status = $this->run_ability( Abilities::HTACCESS_DEBUG, array( 'enabled' => true ) );
		$this->assertNotNull( $status['htaccess_debug_until'] );
		$this->assertTrue( wp_get_ability( Abilities::HTACCESS_DEBUG )->get_meta()['annotations']['destructive'] );

		$status = $this->run_ability( Abilities::HTACCESS_DEBUG, array( 'enabled' => false ) );
		$this->assertNull( $status['htaccess_debug_until'] );
	}
}
