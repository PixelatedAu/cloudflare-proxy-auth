<?php
/**
 * Safe activation.
 *
 * @package Pixelated\OriginLock
 */

namespace Pixelated\OriginLock\Tests;

use Pixelated\OriginLock\Configurator;
use Pixelated\OriginLock\Errors\OriginLockException;
use Pixelated\OriginLock\Htaccess;
use Pixelated\OriginLock\KeyManager;
use Pixelated\OriginLock\Settings;
use Pixelated\OriginLock\Support\Store;

/**
 * Configurator tests.
 */
class ConfiguratorTest extends TestCase {

	/**
	 * Admin request through Cloudflare carrying the key.
	 *
	 * @param string $key Key.
	 */
	private function cf_request( string $key ): array {
		return array(
			'REMOTE_ADDR'        => '172.64.10.10',
			'HTTP_CF_RAY'        => '8abc-SYD',
			'HTTP_X_ORIGIN_AUTH' => $key,
		);
	}

	/**
	 * Apply and return the error code, or '' on success.
	 *
	 * @param string $mode   Mode.
	 * @param array  $server Server vars.
	 * @param bool   $force  Force.
	 */
	private function try_apply( string $mode, array $server, bool $force = false ): string {
		try {
			Configurator::apply( $mode, $server, $force );
		} catch ( OriginLockException $e ) {
			return $e->error_code();
		}
		return '';
	}

	/**
	 * Blocking needs a key first.
	 */
	public function test_requires_key() {
		$this->assertSame( 'key_missing', $this->try_apply( 'enforce', array() ) );
		$this->assertSame( 'off', Settings::get( 'mode' ) );
	}

	/**
	 * A request through Cloudflare with the key allows blocking to be turned on,
	 * and promotes a pending key.
	 */
	public function test_enforce_with_verified_key() {
		$key = KeyManager::create_pending();
		$this->assertSame( '', $this->try_apply( 'enforce', $this->cf_request( $key ) ) );
		$this->assertSame( 'enforce', Settings::get( 'mode' ) );
		$this->assertSame( 'current', KeyManager::match( $key ) );
	}

	/**
	 * Cloudflare traffic without the key stops activation.
	 */
	public function test_refuses_when_cloudflare_does_not_send_key() {
		KeyManager::create_pending();
		$this->assertSame( 'key_not_received', $this->try_apply( 'enforce', $this->cf_request( '' ) ) );
		$this->assertSame( 'off', Settings::get( 'mode' ) );
	}

	/**
	 * Without any request through Cloudflare, blocking needs explicit consent.
	 */
	public function test_unverifiable_path_needs_force() {
		KeyManager::create_pending();
		$this->assertSame( 'cannot_verify_path', $this->try_apply( 'enforce', array( 'REMOTE_ADDR' => '203.0.113.1' ) ) );
		$this->assertSame( '', $this->try_apply( 'enforce', array( 'REMOTE_ADDR' => '203.0.113.1' ), true ) );
		$this->assertSame( 'enforce', Settings::get( 'mode' ) );
	}

	/**
	 * Monitor mode never needs verification.
	 */
	public function test_monitor_mode() {
		KeyManager::create_pending();
		$this->assertSame( '', $this->try_apply( 'monitor', array() ) );
		$this->assertSame( 'monitor', Settings::get( 'mode' ) );
	}

	/**
	 * IP method refuses when the server rewrites addresses.
	 */
	public function test_ip_method_blocked_by_rewrite() {
		Settings::update( array( 'method' => 'ip' ) );
		Store::set( 'pxol_detection', array( 'ip_rewrite' => true ) );
		$this->assertSame( 'ip_method_unavailable', $this->try_apply( 'enforce', array() ) );
	}

	/**
	 * IP method refuses when Cloudflare traffic arrives from a non-Cloudflare address.
	 */
	public function test_ip_method_refuses_rewritten_request() {
		Settings::update( array( 'method' => 'ip' ) );
		$server = array(
			'REMOTE_ADDR'           => '203.0.113.50',
			'HTTP_CF_RAY'           => 'x',
			'HTTP_CF_CONNECTING_IP' => '203.0.113.50',
		);
		$this->assertSame( 'ip_method_unavailable', $this->try_apply( 'enforce', $server ) );
	}

	/**
	 * .htaccess layer: rules written, and removed again when turned off.
	 */
	public function test_htaccess_layer_round_trip() {
		Settings::update( array( 'layer' => 'htaccess' ) );
		$key = KeyManager::create_pending();
		$this->assertSame( '', $this->try_apply( 'enforce', $this->cf_request( $key ) ) );
		$contents = file_get_contents( Htaccess::path() );
		$this->assertStringContainsString( $key, $contents );

		$new = KeyManager::create_pending();
		$this->assertStringContainsString( $new, file_get_contents( Htaccess::path() ), 'Key changes rewrite .htaccess' );

		Configurator::apply( 'off', array() );
		$this->assertFalse( Htaccess::has_block( file_get_contents( Htaccess::path() ) ) );
	}

	/**
	 * A failing live test after writing .htaccess rolls the file back.
	 */
	public function test_htaccess_rolled_back_when_self_test_blocked() {
		Settings::update( array( 'layer' => 'htaccess' ) );
		file_put_contents( Htaccess::path(), "# original\n" );
		$key = KeyManager::create_pending();
		$this->mock_http(
			static function () {
				return self::response( 403, 'Forbidden' );
			}
		);
		$this->assertSame( 'htaccess_self_test_failed', $this->try_apply( 'enforce', $this->cf_request( $key ) ) );
		$this->assertSame( "# original\n", file_get_contents( Htaccess::path() ) );
		$this->assertSame( 'off', Settings::get( 'mode' ) );
	}

	/**
	 * .htaccess is refused on Nginx.
	 */
	public function test_htaccess_refused_on_nginx() {
		$_SERVER['SERVER_SOFTWARE'] = 'nginx/1.25';
		Settings::update( array( 'layer' => 'htaccess' ) );
		KeyManager::create_pending();
		$this->assertSame( 'htaccess_unsupported_server', $this->try_apply( 'enforce', array() ) );
	}

	/**
	 * OpenLiteSpeed cannot do the IP method in .htaccess.
	 */
	public function test_ip_htaccess_refused_on_openlitespeed() {
		$_SERVER['SERVER_SOFTWARE'] = 'LiteSpeed';
		$_SERVER['LSWS_EDITION']    = 'Openlitespeed 1.7';
		Settings::update(
			array(
				'layer'  => 'htaccess',
				'method' => 'ip',
			)
		);
		$this->assertSame( 'htaccess_ip_unsupported', $this->try_apply( 'enforce', array() ) );
	}
}
