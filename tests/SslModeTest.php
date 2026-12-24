<?php
/**
 * Cloudflare SSL/TLS mode: reading it, the optional connection check, and advice.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock\Tests;

use Pixelated\OriginLock\Cloudflare\ApiClient;
use Pixelated\OriginLock\Cloudflare\Connector;
use Pixelated\OriginLock\Cloudflare\OriginCertificate;
use Pixelated\OriginLock\Cloudflare\SslMode;

/**
 * Tests for SslMode and ApiClient::ssl_mode().
 */
class SslModeTest extends TestCase {

	/**
	 * Answers for a connected zone, with $ssl as the settings/ssl answer.
	 *
	 * @param array $ssl Response for /settings/ssl.
	 */
	private function mock_cloudflare( array $ssl ): void {
		$this->mock_http(
			static function ( $url, $args ) use ( $ssl ) {
				if ( str_contains( $url, '/settings/ssl' ) ) {
					return $ssl;
				}
				if ( str_contains( $url, '/user/tokens/verify' ) ) {
					return self::cf_ok( array( 'status' => 'active' ) );
				}
				if ( str_contains( $url, '/rulesets/phases/' ) ) {
					return 'PUT' === $args['method'] ? self::cf_ok( array( 'id' => 'r1' ) ) : self::cf_error( 404, 10003, 'not found' );
				}
				return self::cf_ok(
					array(
						array(
							'id'   => str_repeat( 'c', 32 ),
							'name' => 'example.org',
						),
					)
				);
			}
		);
	}

	/**
	 * A certificate check result.
	 *
	 * @param string $type     Type.
	 * @param bool   $mismatch Whether the server answered for another name.
	 */
	private static function certificate( string $type, bool $mismatch = false ): array {
		return array(
			'time'     => time(),
			'type'     => $type,
			'covers'   => ! $mismatch,
			'mismatch' => $mismatch,
			'expires'  => time() + YEAR_IN_SECONDS,
		);
	}

	/**
	 * The mode is read, and a missing permission is told apart from a failure.
	 */
	public function test_api_reads_mode() {
		$api = new ApiClient( 'cfut_' . str_repeat( 'a', 40 ) );

		$this->mock_http(
			fn() => self::cf_ok(
				array(
					'id'    => 'ssl',
					'value' => 'strict',
				)
			)
		);
		$this->assertSame( 'strict', $api->ssl_mode( 'z' )['value'] );

		$this->mock_http( fn() => self::cf_error( 403, 9109, 'Unauthorized to access requested resource' ) );
		$this->assertSame( 'no_permission', $api->ssl_mode( 'z' )['error'] );

		$this->mock_http( fn() => self::cf_error( 500, 1000, 'Internal error' ) );
		$read = $api->ssl_mode( 'z' );
		$this->assertSame( 'failed', $read['error'] );
		$this->assertStringContainsString( 'Internal error', $read['detail'] );
	}

	/**
	 * Connecting reads the mode, and the connection check shows it as a fifth, optional step.
	 */
	public function test_connect_reads_mode_and_check_shows_it() {
		$this->mock_cloudflare( self::cf_ok( array( 'value' => 'full' ) ) );
		Connector::connect( 'cfut_' . str_repeat( 'a', 40 ) );
		$this->assertSame( 'full', SslMode::last()['value'] );

		$checks = ( new ApiClient( 'cfut_' . str_repeat( 'a', 40 ) ) )->diagnose( 'example.org', str_repeat( 'c', 32 ) );
		$this->assertCount( 5, $checks );
		$this->assertSame( 'pass', $checks[4]['status'] );
		$this->assertStringContainsString( 'Full', $checks[4]['message'] );
	}

	/**
	 * Without the permission, the check warns (not fails) and the notice explains it.
	 */
	public function test_missing_permission_is_optional() {
		$this->mock_cloudflare( self::cf_error( 403, 9109, 'Unauthorized to access requested resource' ) );
		Connector::connect( 'cfut_' . str_repeat( 'a', 40 ) );
		$this->assertSame( 'no_permission', SslMode::last()['error'] );

		$checks = ( new ApiClient( 'cfut_' . str_repeat( 'a', 40 ) ) )->diagnose( 'example.org', str_repeat( 'c', 32 ) );
		$this->assertSame( 'warn', $checks[4]['status'] );
		$this->assertStringContainsString( 'Zone Settings', $checks[4]['message'] );
		$this->assertNull( SslMode::assess( SslMode::last(), null ) );

		OriginCertificate::check();
		ob_start();
		\Pixelated\OriginLock\Admin\View::connection_card();
		$this->assertStringContainsString( 'Zone Settings', ob_get_clean() );
	}

	/**
	 * Without a Cloudflare connection, nothing is read.
	 */
	public function test_not_connected_reads_nothing() {
		$this->assertNull( SslMode::check() );
		$this->assertSame( array(), $this->requests );
	}

	/**
	 * Advice for each mode, taking the certificate into account.
	 */
	public function test_assessment() {
		$mode = static fn( string $value ) => array(
			'time'  => time(),
			'value' => $value,
			'error' => '',
		);

		$strict = SslMode::assess( $mode( 'strict' ), self::certificate( OriginCertificate::SELF_SIGNED, true ) );
		$this->assertSame( 'good', $strict['level'], 'Full (strict) is good even when the plugin read the server\'s default certificate' );

		$full_ready = SslMode::assess( $mode( 'full' ), self::certificate( OriginCertificate::CLOUDFLARE ) );
		$this->assertSame( 'warning', $full_ready['level'] );
		$this->assertTrue( $full_ready['switch'] );
		$this->assertStringContainsString( 'switch now', $full_ready['advice'] );

		$full_self = SslMode::assess( $mode( 'full' ), self::certificate( OriginCertificate::SELF_SIGNED ) );
		$this->assertFalse( $full_self['switch'] );
		$this->assertStringContainsString( '526', $full_self['advice'] );

		$this->assertSame( 'error', SslMode::assess( $mode( 'flexible' ), null )['level'] );
		$this->assertSame( 'error', SslMode::assess( $mode( 'off' ), null )['level'] );
		$this->assertSame( 'info', SslMode::assess( $mode( 'something_new' ), null )['level'] );
		$this->assertNull( SslMode::assess( null, null ) );
	}

	/**
	 * The permission hint: close hides it until the next check, ignore hides it for months.
	 */
	public function test_permission_hint_close_and_ignore() {
		wp_set_current_user( self::factory()->user->create( array( 'role' => 'administrator' ) ) );
		$render = static function (): string {
			ob_start();
			\Pixelated\OriginLock\Admin\View::connection_card();
			return (string) ob_get_clean();
		};
		$mode   = static fn( int $time ) => \Pixelated\OriginLock\Scheduler::set_state(
			'ssl_mode',
			array(
				'time'   => $time,
				'value'  => '',
				'error'  => 'no_permission',
				'detail' => '9109 Unauthorized',
			)
		);
		$mode( 1000 );
		$html   = $render();
		$this->assertStringContainsString( 'pxol-hint', $html );
		$this->assertStringContainsString( 'How to add the permission', $html );
		$this->assertStringContainsString( '#pxol-permissions', $html, 'Links to Token permissions' );
		$this->assertStringContainsString( 'Zone Settings &gt; Read permission', $html, 'The details table shows why the mode was not read' );
		$this->assertStringContainsString( 'Validate your changes', $html );
		$this->assertStringContainsString( 'form="pxol-hint-ssl_permission"', $html, 'Ignore submits the hint form from outside it' );
		$this->assertSame( substr_count( $html, '<form' ), substr_count( $html, '</form>' ), 'No nested forms' );

		\Pixelated\OriginLock\Admin\Hints::dismiss( \Pixelated\OriginLock\Admin\Hints::SSL_PERMISSION, 'close', 1000 );
		$this->assertStringNotContainsString( 'pxol-hint', $render(), 'Closed until the next check' );
		$mode( 2000 );
		$this->assertStringContainsString( 'pxol-hint', $render(), 'Back after the next check' );

		\Pixelated\OriginLock\Admin\Hints::dismiss( \Pixelated\OriginLock\Admin\Hints::SSL_PERMISSION, 'ignore', 2000 );
		$mode( 3000 );
		$this->assertStringNotContainsString( 'pxol-hint', $render(), 'Ignored, even after another check' );
		$this->assertFalse( \Pixelated\OriginLock\Admin\Hints::dismiss( 'unknown', 'close', 1 ) );
	}

	/**
	 * The "switch to Full (strict)" steps link to the Cloudflare pages they name.
	 */
	public function test_switch_steps_are_linked() {
		\Pixelated\OriginLock\Scheduler::set_state( 'origin_certificate', self::certificate( OriginCertificate::CLOUDFLARE ) );
		\Pixelated\OriginLock\Scheduler::set_state(
			'ssl_mode',
			array(
				'time'  => time(),
				'value' => 'full',
				'error' => '',
			)
		);
		ob_start();
		\Pixelated\OriginLock\Admin\View::connection_card();
		$html = (string) ob_get_clean();
		$this->assertStringContainsString( 'ssl-tls/configuration', $html );
		$this->assertStringNotContainsString( '>SSL/TLS <span', $html, 'Only "Configure" is linked' );
		$this->assertStringContainsString( 'switch now', $html );
		$this->assertStringNotContainsString( '<a', SslMode::switch_steps(), 'Plain text stays plain' );
	}

	/**
	 * Notices that ask for a change offer "Validate your changes".
	 */
	public function test_recheck_notices_offer_validate() {
		ob_start();
		\Pixelated\OriginLock\Admin\View::error_entry( \Pixelated\OriginLock\Errors\ErrorCatalog::get( 'not_behind_cloudflare' ) );
		$this->assertStringContainsString( 'Validate your changes', (string) ob_get_clean() );
		ob_start();
		\Pixelated\OriginLock\Admin\View::error_entry( \Pixelated\OriginLock\Errors\ErrorCatalog::get( 'pause_not_enforcing' ) );
		$this->assertStringNotContainsString( 'Validate your changes', (string) ob_get_clean() );
	}
}
