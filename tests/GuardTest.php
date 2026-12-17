<?php
/**
 * Request decisions.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock\Tests;

use Pixelated\OriginLock\Cloudflare\IpRanges;
use Pixelated\OriginLock\Guard;
use Pixelated\OriginLock\KeyManager;
use Pixelated\OriginLock\Settings;

/**
 * Guard::evaluate() tests.
 */
class GuardTest extends TestCase {

	/**
	 * Evaluate with the real key and IP checks.
	 *
	 * @param array<string, mixed> $server   Server vars.
	 * @param array<string, mixed> $settings Settings overrides.
	 */
	private function decide( array $server, array $settings = array() ): array {
		return Guard::evaluate(
			$server,
			array_merge( Settings::defaults(), $settings ),
			array( KeyManager::class, 'match' ),
			array( IpRanges::class, 'contains' )
		);
	}

	/**
	 * Key method: valid, missing and wrong keys.
	 */
	public function test_key_method() {
		$key = KeyManager::create_pending();
		KeyManager::promote_pending( 'test' );

		$ok = $this->decide(
			array(
				'REMOTE_ADDR'        => '172.64.1.1',
				'HTTP_X_ORIGIN_AUTH' => $key,
			)
		);
		$this->assertTrue( $ok['allow'] );
		$this->assertSame( 'current', $ok['slot'] );

		$missing = $this->decide( array( 'REMOTE_ADDR' => '203.0.113.9' ) );
		$this->assertFalse( $missing['allow'] );
		$this->assertSame( 'missing_key', $missing['reason'] );

		$wrong = $this->decide(
			array(
				'REMOTE_ADDR'        => '172.64.1.1',
				'HTTP_X_ORIGIN_AUTH' => 'nope',
			)
		);
		$this->assertFalse( $wrong['allow'] );
		$this->assertSame( 'invalid_key', $wrong['reason'] );
	}

	/**
	 * A custom header name is read from the right server variable.
	 */
	public function test_custom_header_name() {
		$key      = KeyManager::create_pending();
		$decision = $this->decide(
			array(
				'REMOTE_ADDR'          => '203.0.113.9',
				'HTTP_X_MY_SITE_TOKEN' => $key,
			),
			array( 'header_name' => 'X-My-Site-Token' )
		);
		$this->assertTrue( $decision['allow'] );
		$this->assertSame( 'pending', $decision['slot'] );
	}

	/**
	 * IP method: Cloudflare addresses only.
	 */
	public function test_ip_method() {
		$this->assertTrue( $this->decide( array( 'REMOTE_ADDR' => '104.16.5.5' ), array( 'method' => 'ip' ) )['allow'] );
		$this->assertTrue( $this->decide( array( 'REMOTE_ADDR' => '2606:4700::1' ), array( 'method' => 'ip' ) )['allow'] );
		$blocked = $this->decide( array( 'REMOTE_ADDR' => '203.0.113.9' ), array( 'method' => 'ip' ) );
		$this->assertFalse( $blocked['allow'] );
		$this->assertSame( 'not_cloudflare_ip', $blocked['reason'] );
	}

	/**
	 * Loopback and configured server addresses always pass.
	 */
	public function test_server_addresses_pass() {
		$this->assertSame( 'loopback', $this->decide( array( 'REMOTE_ADDR' => '127.0.0.1' ) )['reason'] );
		$this->assertSame( 'loopback', $this->decide( array( 'REMOTE_ADDR' => '::1' ) )['reason'] );
		$server = $this->decide( array( 'REMOTE_ADDR' => '198.51.100.7' ), array( 'server_ips' => array( '198.51.100.7' ) ) );
		$this->assertTrue( $server['allow'] );
		$this->assertSame( 'server_ip', $server['reason'] );
	}

	/**
	 * No REMOTE_ADDR and no key is blocked.
	 */
	public function test_empty_request_blocked() {
		$this->assertFalse( $this->decide( array() )['allow'] );
	}
}
