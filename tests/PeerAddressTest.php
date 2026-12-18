<?php
/**
 * The IP check through the connection's own address, when the web server
 * replaces REMOTE_ADDR with the visitor's (LiteSpeed's PROXY_REMOTE_ADDR).
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock\Tests;

use Pixelated\OriginLock\Cloudflare\Detector;
use Pixelated\OriginLock\Cloudflare\IpRanges;
use Pixelated\OriginLock\Configurator;
use Pixelated\OriginLock\Guard;
use Pixelated\OriginLock\Htaccess;
use Pixelated\OriginLock\KeyManager;
use Pixelated\OriginLock\Notices;
use Pixelated\OriginLock\Probe;
use Pixelated\OriginLock\Settings;
use Pixelated\OriginLock\Support\Store;

/**
 * Peer address tests.
 */
class PeerAddressTest extends TestCase {

	private const CF      = '172.64.1.1';
	private const VISITOR = '203.0.113.9';

	/**
	 * Evaluate with the real key and IP checks.
	 *
	 * @param array<string, mixed> $server   Server vars.
	 * @param array<string, mixed> $settings Settings overrides.
	 */
	private function decide( array $server, array $settings = array() ): array {
		return Guard::evaluate(
			$server,
			array_merge( Settings::defaults(), array( 'peer_var' => 'PROXY_REMOTE_ADDR' ), $settings ),
			array( KeyManager::class, 'match' ),
			array( IpRanges::class, 'contains' )
		);
	}

	/**
	 * A request through Cloudflare on a server that replaced REMOTE_ADDR.
	 *
	 * @param array<string, mixed> $extra More server vars.
	 */
	private static function via_cloudflare( array $extra = array() ): array {
		return array_merge(
			array(
				'REMOTE_ADDR'           => self::VISITOR,
				'PROXY_REMOTE_ADDR'     => self::CF,
				'HTTP_CF_RAY'           => '8f2a1b3c4d5e6f70-SYD',
				'HTTP_CF_CONNECTING_IP' => self::VISITOR,
			),
			$extra
		);
	}

	/**
	 * The probe notices the variable only when it holds a Cloudflare address.
	 */
	public function test_observe() {
		$seen = Probe::observe( self::via_cloudflare() );
		$this->assertTrue( $seen['ip_rewritten'] );
		$this->assertSame( 'PROXY_REMOTE_ADDR', $seen['peer_var'] );
		$this->assertSame( self::CF, $seen['peer_addr'] );

		$this->assertSame( '', Probe::observe( self::via_cloudflare( array( 'PROXY_REMOTE_ADDR' => '198.51.100.20' ) ) )['peer_var'] );
		$this->assertSame( '', Probe::observe( self::via_cloudflare( array( 'PROXY_REMOTE_ADDR' => null ) ) )['peer_var'] );
	}

	/**
	 * The IP check, alone or with the key, uses the connection's address.
	 */
	public function test_ip_check_uses_connection_address() {
		$this->assertSame( 'cloudflare_ip', $this->decide( self::via_cloudflare(), array( 'method' => Settings::METHOD_IP ) )['reason'] );

		$key = KeyManager::create_pending();
		KeyManager::promote_pending( 'test' );
		$both = array( 'method' => Settings::METHOD_BOTH );
		$this->assertTrue( $this->decide( self::via_cloudflare( array( 'HTTP_X_ORIGIN_AUTH' => $key ) ), $both )['allow'] );
		$this->assertSame( 'missing_key', $this->decide( self::via_cloudflare(), $both )['reason'] );

		// Straight to the server, with the key: the connection is not Cloudflare's.
		$direct = $this->decide(
			array(
				'REMOTE_ADDR'        => self::VISITOR,
				'HTTP_X_ORIGIN_AUTH' => $key,
			),
			$both
		);
		$this->assertFalse( $direct['allow'] );
		$this->assertSame( 'not_cloudflare_ip', $direct['reason'] );
	}

	/**
	 * A visitor-IP header claiming to be this server does not unlock the
	 * loopback or server-address exceptions when the real connection is
	 * someone else's.
	 */
	public function test_spoofed_visitor_ip_is_not_trusted() {
		$attacker = '198.51.100.66';
		foreach ( array( '127.0.0.1', '::1', '192.0.2.10' ) as $claimed ) {
			$decision = $this->decide(
				array(
					'REMOTE_ADDR'       => $claimed,
					'PROXY_REMOTE_ADDR' => $attacker,
				),
				array( 'server_ips' => array( '192.0.2.10' ) )
			);
			$this->assertFalse( $decision['allow'], $claimed );
			$this->assertSame( $attacker, $decision['remote'] );
		}
		// The server's own requests (no replacement, no variable) still pass.
		$this->assertSame( 'loopback', $this->decide( array( 'REMOTE_ADDR' => '127.0.0.1' ) )['reason'] );
	}

	/**
	 * Without a confirmed variable nothing changes, and only listed names are accepted.
	 */
	public function test_only_confirmed_variables() {
		$this->assertSame(
			'not_cloudflare_ip',
			$this->decide(
				self::via_cloudflare(),
				array(
					'method'   => Settings::METHOD_IP,
					'peer_var' => '',
				)
			)['reason']
		);
		$this->assertSame( self::VISITOR, Probe::connecting_address( self::via_cloudflare( array( 'HTTP_X_FAKE' => self::CF ) ), 'HTTP_X_FAKE' ) );

		Settings::update( array( 'peer_var' => 'HTTP_X_FAKE' ) );
		$this->assertSame( '', Settings::get( 'peer_var' ) );
		Settings::update( array( 'peer_var' => 'PROXY_REMOTE_ADDR' ) );
		$this->assertSame( 'PROXY_REMOTE_ADDR', Settings::get( 'peer_var' ) );
	}

	/**
	 * When the server stops providing the variable, the block log says so.
	 */
	public function test_missing_variable_is_named() {
		$decision = $this->decide( self::via_cloudflare( array( 'PROXY_REMOTE_ADDR' => null ) ), array( 'method' => Settings::METHOD_IP ) );
		$this->assertFalse( $decision['allow'] );
		$this->assertSame( 'peer_address_missing', $decision['reason'] );
		$this->assertStringContainsString( 'no longer provides', Guard::reason_label( 'peer_address_missing' ) );
	}

	/**
	 * Detection: the IP method comes back, but .htaccess only checks the key.
	 */
	public function test_detection_and_htaccess() {
		Store::set(
			Detector::OPTION,
			array(
				'ip_rewrite' => true,
				'peer_var'   => '',
			)
		);
		$this->assertTrue( Detector::ip_method_blocked() );
		$this->assertFalse( Detector::ip_check_in_wordpress_only() );

		Store::set(
			Detector::OPTION,
			array(
				'ip_rewrite' => true,
				'peer_var'   => 'PROXY_REMOTE_ADDR',
			)
		);
		$this->assertFalse( Detector::ip_method_blocked() );
		$this->assertTrue( Detector::ip_check_in_wordpress_only() );

		KeyManager::create_pending();
		KeyManager::promote_pending( 'test' );
		$settings = array_merge( Settings::all(), array( 'method' => Settings::METHOD_BOTH ) );
		$block    = Configurator::block( $settings );
		$this->assertSame( Configurator::block( array_merge( $settings, array( 'method' => Settings::METHOD_KEY ) ) ), $block, 'Both: .htaccess checks the key only' );
		$this->assertStringNotContainsString( 'Require ip', $block );
	}

	/**
	 * "Require all granted" elsewhere in .htaccess is only a problem while
	 * the plugin's block holds "Require ip" rules: not when .htaccess checks
	 * the key and WordPress checks the IP address.
	 */
	public function test_conflict_warning_only_with_require_rules() {
		file_put_contents( Htaccess::path(), "<Files x>\nRequire all granted\n</Files>\n" );
		Settings::update(
			array(
				'mode'   => Settings::MODE_ENFORCE,
				'layer'  => Settings::LAYER_HTACCESS,
				'method' => Settings::METHOD_BOTH,
			)
		);
		Store::set( Detector::OPTION, array( 'ip_rewrite' => false ) );
		Configurator::check_conflicts();
		$this->assertArrayHasKey( 'htaccess_conflicting_require', Notices::all(), 'Require ip rules in .htaccess: warned' );

		Store::set(
			Detector::OPTION,
			array(
				'ip_rewrite' => true,
				'peer_var'   => 'PROXY_REMOTE_ADDR',
			)
		);
		Configurator::check_conflicts();
		$this->assertArrayNotHasKey( 'htaccess_conflicting_require', Notices::all(), 'IP check in WordPress only: no warning, old one removed' );

		Store::set( Detector::OPTION, array( 'ip_rewrite' => false ) );
		Settings::update( array( 'layer' => Settings::LAYER_PHP ) );
		Configurator::check_conflicts();
		$this->assertArrayNotHasKey( 'htaccess_conflicting_require', Notices::all(), 'WordPress layer: no warning' );
	}
}
