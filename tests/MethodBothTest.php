<?php
/**
 * Using the secret header and Cloudflare's IP addresses together.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock\Tests;

use Pixelated\OriginLock\Admin\Actions;
use Pixelated\OriginLock\Cloudflare\IpRanges;
use Pixelated\OriginLock\Errors\OriginLockException;
use Pixelated\OriginLock\Guard;
use Pixelated\OriginLock\KeyManager;
use Pixelated\OriginLock\Rules;
use Pixelated\OriginLock\Settings;

/**
 * The "both" method.
 */
class MethodBothTest extends TestCase {

	/**
	 * Ticked checks map to a method; helpers say which checks a method uses.
	 */
	public function test_method_helpers() {
		$this->assertSame( Settings::METHOD_BOTH, Settings::method_from_parts( array( 'key', 'ip' ) ) );
		$this->assertSame( Settings::METHOD_BOTH, Settings::method_from_parts( array( '', 'ip', 'key' ) ) );
		$this->assertSame( Settings::METHOD_KEY, Settings::method_from_parts( array( '', 'key' ) ) );
		$this->assertSame( Settings::METHOD_IP, Settings::method_from_parts( array( 'ip' ) ) );
		$this->assertSame( '', Settings::method_from_parts( array( '' ) ) );
		$this->assertSame( '', Settings::method_from_parts( array( 'both', 'nope' ) ) );

		$this->assertTrue( Settings::uses_key( Settings::METHOD_BOTH ) );
		$this->assertTrue( Settings::uses_ip( Settings::METHOD_BOTH ) );
		$this->assertTrue( Settings::uses_key( Settings::METHOD_KEY ) );
		$this->assertFalse( Settings::uses_ip( Settings::METHOD_KEY ) );
		$this->assertFalse( Settings::uses_key( Settings::METHOD_IP ) );
		$this->assertFalse( Settings::uses_key( '' ) );

		Settings::update( array( 'method' => array( 'key', 'ip' ) ) );
		$this->assertSame( Settings::METHOD_BOTH, Settings::get( 'method' ) );
		$this->assertTrue( Settings::uses_ip() );
		Settings::update( array( 'method' => 'nonsense' ) );
		$this->assertSame( Settings::METHOD_KEY, Settings::get( 'method' ) );
	}

	/**
	 * With both, a request needs a Cloudflare address and the key.
	 */
	public function test_guard_requires_both_checks() {
		$key = KeyManager::create_pending();
		KeyManager::promote_pending( 'test' );
		$decide = static fn( array $server ) => Guard::evaluate(
			$server,
			array_merge( Settings::defaults(), array( 'method' => Settings::METHOD_BOTH ) ),
			array( KeyManager::class, 'match' ),
			array( IpRanges::class, 'contains' )
		);

		$ok = $decide(
			array(
				'REMOTE_ADDR'        => '172.64.1.1',
				'HTTP_X_ORIGIN_AUTH' => $key,
			)
		);
		$this->assertTrue( $ok['allow'] );

		$no_key = $decide( array( 'REMOTE_ADDR' => '172.64.1.1' ) );
		$this->assertFalse( $no_key['allow'] );
		$this->assertSame( 'missing_key', $no_key['reason'] );

		$not_cf = $decide(
			array(
				'REMOTE_ADDR'        => '203.0.113.9',
				'HTTP_X_ORIGIN_AUTH' => $key,
			)
		);
		$this->assertFalse( $not_cf['allow'] );
		$this->assertSame( 'not_cloudflare_ip', $not_cf['reason'] );
	}

	/**
	 * The combined .htaccess block holds both sets of conditions; the single
	 * method blocks are unchanged, so updating does not look like an edit.
	 */
	public function test_htaccess_rules() {
		$v4   = array( '173.245.48.0/20' );
		$v6   = array( '2400:cb00::/32' );
		$both = Rules::htaccess( Settings::METHOD_BOTH, 'X-Origin-Auth', array( 'secretkey123' ), $v4, $v6, array() );

		$this->assertStringStartsWith( '# BEGIN ' . Rules::MARKER, $both );
		$this->assertStringEndsWith( '# END ' . Rules::MARKER, $both );
		$this->assertSame( 1, substr_count( $both, '# BEGIN ' ) );
		$this->assertSame( 1, substr_count( $both, Rules::GENERATED_BY ) );
		$this->assertStringContainsString( 'requests must pass both checks', $both );
		$this->assertStringContainsString( 'secretkey123', $both );
		$this->assertStringContainsString( '173.245.48.0/20', $both );
		$this->assertStringContainsString( '2400:cb00::/32', $both );
		$this->assertStringContainsString( '<RequireAny>', $both );
		$this->assertStringContainsString( 'RewriteRule ^ - [F,L]', $both );
		$this->assertLessThan( strpos( $both, 'RewriteEngine On' ), strpos( $both, '</RequireAny>' ) );

		$this->assertSame( Rules::htaccess_key( 'X-Origin-Auth', array( 'k' ), array() ), Rules::htaccess( Settings::METHOD_KEY, 'X-Origin-Auth', array( 'k' ), $v4, $v6, array() ) );
		$this->assertSame( Rules::htaccess_ip( $v4, $v6, array() ), Rules::htaccess( Settings::METHOD_IP, 'X-Origin-Auth', array( 'k' ), $v4, $v6, array() ) );
	}

	/**
	 * Nginx rules for both: an allow list followed by the header check.
	 */
	public function test_nginx_rules() {
		$both = Rules::nginx( Settings::METHOD_BOTH, 'X-Origin-Auth', 'secretkey123', array( '173.245.48.0/20' ), array() );
		$this->assertStringContainsString( 'allow 173.245.48.0/20;', $both );
		$this->assertStringContainsString( 'deny all;', $both );
		$this->assertStringContainsString( '$http_x_origin_auth = "secretkey123"', $both );
		$this->assertLessThan( strpos( $both, 'set $pxol_allow' ), strpos( $both, 'deny all;' ) );

		$this->assertStringNotContainsString( 'deny all;', Rules::nginx( Settings::METHOD_KEY, 'X-Origin-Auth', 'k', array( '173.245.48.0/20' ), array() ) );
		$this->assertStringNotContainsString( 'pxol_allow', Rules::nginx( Settings::METHOD_IP, 'X-Origin-Auth', 'k', array( '173.245.48.0/20' ), array() ) );
	}

	/**
	 * Saving settings with neither box ticked is refused.
	 */
	public function test_saving_without_a_method_is_refused() {
		wp_set_current_user( self::factory()->user->create( array( 'role' => 'administrator' ) ) );
		$save = new \ReflectionMethod( Actions::class, 'save_settings' );
		$save->setAccessible( true );

		$_POST['pxol_fields'] = 'method';
		$_POST['pxol']        = array( 'method' => array( '' ) );
		try {
			$save->invoke( null );
			$this->fail( 'Saving with no method should be refused.' );
		} catch ( OriginLockException $e ) {
			$this->assertSame( 'method_required', $e->error_code() );
		} finally {
			unset( $_POST['pxol'], $_POST['pxol_fields'] );
		}
		$this->assertSame( Settings::METHOD_KEY, Settings::get( 'method' ) );
	}
}
