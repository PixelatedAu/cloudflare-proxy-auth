<?php
/**
 * Health summary, dashboard widget and origin certificate checks.
 *
 * @package Pixelated\OriginLock
 */

namespace Pixelated\OriginLock\Tests;

use Pixelated\OriginLock\Admin\DashboardWidget;
use Pixelated\OriginLock\Admin\View;
use Pixelated\OriginLock\Cloudflare\OriginCertificate;
use Pixelated\OriginLock\Health;
use Pixelated\OriginLock\KeyManager;
use Pixelated\OriginLock\Server\ServerIpDetector;
use Pixelated\OriginLock\Settings;

/**
 * Tests for Health, DashboardWidget and OriginCertificate.
 */
class HealthCertificateTest extends TestCase {

	/**
	 * A parsed certificate.
	 *
	 * @param array<string, string> $issuer  Issuer.
	 * @param string                $names   subjectAltName.
	 * @param int                   $expires Expiry.
	 */
	private static function cert( array $issuer, string $names = 'DNS:example.org, DNS:*.example.org', int $expires = 0 ): array {
		return array(
			'issuer'         => $issuer,
			'subject'        => array( 'CN' => 'example.org' ),
			'validTo_time_t' => $expires ? $expires : time() + YEAR_IN_SECONDS,
			'extensions'     => array( 'subjectAltName' => $names ),
		);
	}

	/**
	 * Read result.
	 *
	 * @param array $cert    Certificate.
	 * @param bool  $trusted Trusted by public CAs.
	 */
	private static function read( array $cert, bool $trusted = false ): array {
		return array(
			'connected' => true,
			'cert'      => $cert,
			'trusted'   => $trusted,
			'address'   => '127.0.0.1',
			'error'     => '',
		);
	}

	/**
	 * Certificate kinds are told apart.
	 */
	public function test_certificate_types() {
		$cf = OriginCertificate::classify(
			self::read(
				self::cert(
					array(
						'O'  => 'CloudFlare, Inc.',
						'OU' => 'CloudFlare Origin SSL Certificate Authority',
					)
				)
			),
			'www.example.org',
			time()
		);
		$this->assertSame( OriginCertificate::CLOUDFLARE, $cf['type'] );
		$this->assertSame( 'good', OriginCertificate::level( $cf ) );

		$public = OriginCertificate::classify( self::read( self::cert( array( 'O' => "Let's Encrypt" ) ), true ), 'example.org', time() );
		$this->assertSame( OriginCertificate::PUBLIC, $public['type'] );

		$self = OriginCertificate::classify( self::read( array_merge( self::cert( array( 'CN' => 'example.org' ) ) ) ), 'example.org', time() );
		$this->assertSame( OriginCertificate::SELF_SIGNED, $self['type'] );
		$this->assertSame( 'warning', OriginCertificate::level( $self ) );

		$none = OriginCertificate::classify( array( 'connected' => false ), 'example.org', time() );
		$this->assertSame( OriginCertificate::NONE, $none['type'] );
		$this->assertSame( 'info', OriginCertificate::level( $none ) );
	}

	/**
	 * Expiry is an error; a certificate for another name (the server's
	 * default) is reported as "could not be checked", not as a fault.
	 */
	public function test_certificate_problems() {
		$other = OriginCertificate::classify( self::read( self::cert( array( 'O' => 'X' ), 'DNS:server1.host.net' ) ), 'example.org', time() );
		$this->assertFalse( $other['covers'] );
		$this->assertTrue( $other['mismatch'] );
		$this->assertSame( 'info', OriginCertificate::level( $other ) );
		$this->assertStringStartsWith( 'Could not be checked', OriginCertificate::summary( $other ) );
		$this->assertStringContainsString( 'server1.host.net', OriginCertificate::advice( $other ) );
		$this->assertStringNotContainsString( 'not from a trusted authority', OriginCertificate::summary( $other ) );

		$old = OriginCertificate::classify( self::read( self::cert( array( 'O' => 'X' ), 'DNS:example.org', time() - DAY_IN_SECONDS ), true ), 'example.org', time() );
		$this->assertSame( 'error', OriginCertificate::level( $old ) );

		$this->assertFalse( OriginCertificate::covers( self::cert( array(), 'DNS:*.example.org' ), 'a.b.example.org' ), 'Wildcards cover one level only' );
	}

	/**
	 * The address used in the "confirm it from outside" command.
	 */
	public function test_public_address_for_outside_check() {
		$candidates = array(
			array(
				'ip'   => '10.0.0.5',
				'kind' => 'server',
			),
			array(
				'ip'   => '45.76.10.9',
				'kind' => 'outgoing',
			),
			array(
				'ip'   => '139.99.20.7',
				'kind' => 'server',
			),
		);
		$this->assertSame(
			array(
				'ip'   => '139.99.20.7',
				'kind' => 'server',
			),
			ServerIpDetector::public_address( $candidates, null ),
			'Public web server address beats outgoing; private ones are skipped'
		);

		$cert = array(
			'covers'   => true,
			'mismatch' => false,
			'address'  => '103.42.1.44',
		);
		$this->assertSame( '103.42.1.44', ServerIpDetector::public_address( $candidates, $cert )['ip'], 'The address serving the site\'s certificate wins' );
		$this->assertSame( '139.99.20.7', ServerIpDetector::public_address( $candidates, array_merge( $cert, array( 'mismatch' => true ) ) )['ip'] );
		$this->assertSame( '139.99.20.7', ServerIpDetector::public_address( $candidates, array_merge( $cert, array( 'address' => '127.0.0.1' ) ) )['ip'] );

		$this->assertNull( ServerIpDetector::public_address( array( array( 'ip' => '192.168.1.2' ) ), null ) );
	}

	/**
	 * The outside test command skips the certificate check (Origin
	 * Certificates are only trusted by Cloudflare) and brackets IPv6.
	 */
	public function test_outside_test_command() {
		$this->assertSame( 'curl -k -s --max-time 10 -o /dev/null -w "%{http_code}\n" --resolve example.org:443:139.99.20.7 https://example.org/', View::outside_test_command( 'example.org', '139.99.20.7' ) );
		$this->assertStringContainsString( ':443:[2001:4860::8]', View::outside_test_command( 'example.org', '2001:4860::8' ) );
		$this->assertStringContainsString( ':443:ORIGIN_IP ', View::outside_test_command( 'example.org', null ) );
	}

	/**
	 * An address only seen leaving the server is marked unconfirmed.
	 */
	public function test_outside_test_flags_outgoing_only_address() {
		$outgoing = array(
			'server_ips' => array(
				array(
					'ip'   => '45.76.10.9',
					'kind' => 'outgoing',
				),
			),
		);
		ob_start();
		View::outside_test( $outgoing );
		$html = ob_get_clean();
		$this->assertStringContainsString( '45.76.10.9', $html );
		$this->assertStringContainsString( 'Not confirmed', $html );
		$this->assertStringContainsString( 'curl -k', $html );

		$outgoing['server_ips'][0]['kind'] = 'server';
		ob_start();
		View::outside_test( $outgoing );
		$this->assertStringNotContainsString( 'Not confirmed', ob_get_clean() );
	}

	/**
	 * Health: deliberate states vs real problems.
	 */
	public function test_health() {
		$this->assertFalse( Health::check()['ok'] );
		$this->assertTrue( Health::check()['deliberate'], 'Not set up is a choice, not a fault' );

		KeyManager::create_pending();
		Settings::update(
			array(
				'mode'  => Settings::MODE_ENFORCE,
				'layer' => Settings::LAYER_PHP,
			)
		);
		$this->assertTrue( Health::check()['ok'] );

		Settings::update( array( 'layer' => Settings::LAYER_HTACCESS ) );
		$health = Health::check();
		$this->assertFalse( $health['ok'] );
		$this->assertFalse( $health['deliberate'] );
		$this->assertNotEmpty( $health['problems'] );
	}

	/**
	 * Non-managers see a simple status, and managers are told about faults.
	 */
	public function test_widget_basic_view_notifies() {
		KeyManager::create_pending();
		Settings::update(
			array(
				'mode'  => Settings::MODE_ENFORCE,
				'layer' => Settings::LAYER_HTACCESS,
			)
		);
		self::factory()->user->create( array( 'role' => 'administrator' ) );
		wp_set_current_user( self::factory()->user->create( array( 'role' => 'editor' ) ) );
		reset_phpmailer_instance();

		ob_start();
		DashboardWidget::render();
		$html = ob_get_clean();

		$this->assertStringContainsString( 'Not properly protected by Cloudflare', $html );
		$this->assertStringContainsString( 'administrator has been notified', $html );
		$this->assertStringNotContainsString( 'Blocking in', $html, 'No details for non-managers' );
		$this->assertNotEmpty( tests_retrieve_phpmailer_instance()->get_sent() );
	}

	/**
	 * Managers see the details.
	 */
	public function test_widget_verbose_view() {
		wp_set_current_user( self::factory()->user->create( array( 'role' => 'administrator' ) ) );
		ob_start();
		DashboardWidget::render();
		$html = ob_get_clean();
		$this->assertStringContainsString( 'Blocking in', $html );
		$this->assertStringContainsString( 'has not been set up', $html );
	}
}
