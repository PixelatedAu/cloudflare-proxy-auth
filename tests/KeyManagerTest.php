<?php
/**
 * Keys.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock\Tests;

use Pixelated\OriginLock\Errors\OriginLockException;
use Pixelated\OriginLock\KeyManager;
use Pixelated\OriginLock\Settings;

/**
 * KeyManager tests.
 */
class KeyManagerTest extends TestCase {

	/**
	 * Keys are long, random and safe in headers and regexes.
	 */
	public function test_generate() {
		$a = KeyManager::generate();
		$b = KeyManager::generate();
		$this->assertSame( KeyManager::LENGTH, strlen( $a ) );
		$this->assertMatchesRegularExpression( '/^[A-Za-z0-9]+$/', $a );
		$this->assertNotSame( $a, $b );
	}

	/**
	 * Pending, current and previous keys move through their slots safely.
	 */
	public function test_pending_promotion_and_grace() {
		$first = KeyManager::create_pending();
		$this->assertSame( 'pending', KeyManager::match( $first ) );
		$this->assertSame( $first, KeyManager::active() );

		KeyManager::promote_pending( 'test' );
		$this->assertSame( 'current', KeyManager::match( $first ) );

		$second = KeyManager::create_pending();
		$this->assertSame( 'current', KeyManager::match( $first ), 'Old key keeps working while the new one is pending' );
		$this->assertSame( 'pending', KeyManager::match( $second ) );
		$this->assertSame( $second, KeyManager::active() );

		KeyManager::promote_pending( 'test' );
		$this->assertSame( 'previous', KeyManager::match( $first ), 'Old key has a grace period' );
		$this->assertSame( 'current', KeyManager::match( $second ) );
		$this->assertCount( 2, KeyManager::accepted() );

		$state                     = KeyManager::state();
		$state['previous_expires'] = time() - 1;
		update_option( KeyManager::OPTION, $state );
		$this->assertSame( '', KeyManager::match( $first ), 'Expired previous key is refused' );
		$this->assertTrue( KeyManager::expire_previous() );
		$this->assertSame( array( $second ), KeyManager::accepted() );
	}

	/**
	 * Empty and wrong values never match.
	 */
	public function test_match_rejects_empty_and_wrong() {
		$this->assertSame( '', KeyManager::match( '' ) );
		KeyManager::create_pending();
		$this->assertSame( '', KeyManager::match( '' ) );
		$this->assertSame( '', KeyManager::match( 'wrong' ) );
	}

	/**
	 * Changing accepted keys fires the hook that rewrites .htaccess.
	 */
	public function test_keys_changed_hook() {
		$fired = did_action( 'pxol_keys_changed' );
		KeyManager::create_pending();
		$this->assertSame( $fired + 1, did_action( 'pxol_keys_changed' ) );
	}

	/**
	 * Rotation through the API: success promotes, failure keeps the old key.
	 */
	public function test_rotate_via_api() {
		\Pixelated\OriginLock\Cloudflare\ApiClient::store_token( str_repeat( 'a', 40 ) );
		Settings::update(
			array(
				'cf_zone_id'   => str_repeat( 'f', 32 ),
				'cf_zone_name' => 'example.org',
			)
		);
		KeyManager::create_pending();
		KeyManager::promote_pending( 'setup' );
		$old = KeyManager::active();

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
		KeyManager::rotate_via_api();
		$new = KeyManager::active();
		$this->assertNotSame( $old, $new );
		$this->assertSame( 'current', KeyManager::match( $new ) );
		$this->assertSame( 'previous', KeyManager::match( $old ) );
		$patch = end( $this->requests );
		$this->assertSame( 'PATCH', $patch['args']['method'] );
		$this->assertStringContainsString( $new, $patch['args']['body'] );

		$this->mock_http(
			function () {
				return self::cf_error( 403, 10000, 'Authentication error' );
			}
		);
		try {
			KeyManager::rotate_via_api();
			$this->fail( 'Expected rotation to fail' );
		} catch ( OriginLockException $e ) {
			$this->assertSame( 'cf_rule_sync_failed', $e->error_code() );
		}
		$this->assertSame( $new, KeyManager::active(), 'Failed rotation keeps the current key' );
		$this->assertSame( '', KeyManager::state()['pending'], 'Failed rotation discards the unused key' );
	}
}
