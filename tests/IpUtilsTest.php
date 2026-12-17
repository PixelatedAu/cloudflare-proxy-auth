<?php
/**
 * IP helpers.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock\Tests;

use Pixelated\OriginLock\Support\IpUtils;

/**
 * IpUtils tests.
 */
class IpUtilsTest extends TestCase {

	/**
	 * CIDR matching for IPv4 and IPv6.
	 */
	public function test_in_cidr() {
		$this->assertTrue( IpUtils::in_cidr( '103.21.244.1', '103.21.244.0/22' ) );
		$this->assertTrue( IpUtils::in_cidr( '103.21.247.255', '103.21.244.0/22' ) );
		$this->assertFalse( IpUtils::in_cidr( '103.21.248.0', '103.21.244.0/22' ) );
		$this->assertTrue( IpUtils::in_cidr( '2606:4700:10::6816:1', '2606:4700::/32' ) );
		$this->assertFalse( IpUtils::in_cidr( '2606:4701::1', '2606:4700::/32' ) );
		$this->assertTrue( IpUtils::in_cidr( '2a06:98c7::1', '2a06:98c0::/29' ) );
		$this->assertFalse( IpUtils::in_cidr( '2a06:98c8::1', '2a06:98c0::/29' ) );
		$this->assertFalse( IpUtils::in_cidr( '103.21.244.1', '2606:4700::/32' ), 'IPv4 never matches an IPv6 range' );
		$this->assertTrue( IpUtils::in_cidr( '10.0.0.5', '10.0.0.5' ), 'Bare address is an exact match' );
		$this->assertFalse( IpUtils::in_cidr( 'garbage', '10.0.0.0/8' ) );
	}

	/**
	 * CIDR validation.
	 */
	public function test_is_cidr() {
		$this->assertTrue( IpUtils::is_cidr( '173.245.48.0/20' ) );
		$this->assertTrue( IpUtils::is_cidr( '2400:cb00::/32' ) );
		$this->assertFalse( IpUtils::is_cidr( '173.245.48.0/33' ) );
		$this->assertFalse( IpUtils::is_cidr( '2400:cb00::/129' ) );
		$this->assertFalse( IpUtils::is_cidr( '1.2.3.4/x' ) );
		$this->assertFalse( IpUtils::is_cidr( '1.2.3/24' ) );
	}

	/**
	 * Normalisation, loopback and private ranges.
	 */
	public function test_normalize_and_classify() {
		$this->assertSame( '2001:db8::1', IpUtils::normalize( '2001:0db8:0000:0000:0000:0000:0000:0001' ) );
		$this->assertSame( '::1', IpUtils::normalize( '[::1]' ) );
		$this->assertNull( IpUtils::normalize( 'example.com' ) );
		$this->assertTrue( IpUtils::is_loopback( '127.0.0.53' ) );
		$this->assertTrue( IpUtils::is_loopback( '::1' ) );
		$this->assertTrue( IpUtils::is_private( '192.168.1.10' ) );
		$this->assertFalse( IpUtils::is_private( '8.8.8.8' ) );
	}
}
