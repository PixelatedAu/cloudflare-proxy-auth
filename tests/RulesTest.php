<?php
/**
 * Web server rules.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock\Tests;

use Pixelated\OriginLock\Cloudflare\IpRanges;
use Pixelated\OriginLock\Rules;

/**
 * Rules tests.
 */
class RulesTest extends TestCase {

	/**
	 * Key block matches the requested layout, with escaped addresses.
	 */
	public function test_htaccess_key_block() {
		$block = Rules::htaccess_key( 'X-Origin-Auth', array( 'KeyOne', 'KeyTwo' ), array( '203.0.113.5', '2001:db8::5' ) );
		$this->assertStringStartsWith( '# BEGIN force all traffic through Cloudflare', $block );
		$this->assertStringEndsWith( '# END force all traffic through Cloudflare', $block );
		$this->assertStringContainsString( '# Using Header Key', $block );
		$this->assertStringContainsString( 'RewriteCond %{REMOTE_ADDR} !^(127\.0\.0\.1|\:\:1|203\.0\.113\.5|2001\:db8\:\:5)$', $block );
		$this->assertStringContainsString( 'RewriteCond %{HTTP:X-Origin-Auth} !^(KeyOne|KeyTwo)$', $block );
		$this->assertStringContainsString( 'RewriteRule ^ - [F,L]', $block );
	}

	/**
	 * The generated patterns behave correctly as regular expressions.
	 */
	public function test_key_pattern_semantics() {
		$block = Rules::htaccess_key( 'X-Origin-Auth', array( 'Abc123' ), array( '203.0.113.5' ) );
		preg_match( '/REMOTE_ADDR\} !(\S+)/', $block, $ip );
		preg_match( '/X-Origin-Auth\} !(\S+)/', $block, $key );
		$this->assertMatchesRegularExpression( '/' . $ip[1] . '/', '203.0.113.5' );
		$this->assertDoesNotMatchRegularExpression( '/' . $ip[1] . '/', '203.0.113.55' );
		$this->assertDoesNotMatchRegularExpression( '/' . $ip[1] . '/', '203x0x113x5' );
		$this->assertMatchesRegularExpression( '/' . $key[1] . '/', 'Abc123' );
		$this->assertDoesNotMatchRegularExpression( '/' . $key[1] . '/', 'Abc1234' );
	}

	/**
	 * IP block lists loopback, server and every Cloudflare range.
	 */
	public function test_htaccess_ip_block() {
		$ranges = IpRanges::bundled();
		$block  = Rules::htaccess_ip( $ranges['v4'], $ranges['v6'], array( '203.0.113.5' ) );
		$this->assertStringContainsString( '# Using IP CF Addresses', $block );
		$this->assertStringContainsString( 'Require ip 127.0.0.1 ::1 203.0.113.5', $block );
		foreach ( array_merge( $ranges['v4'], $ranges['v6'] ) as $range ) {
			$this->assertStringContainsString( $range, $block );
		}
		$this->assertStringContainsString( '<RequireAny>', $block );
		$this->assertStringContainsString( '<IfModule mod_authz_core.c>', $block );
	}

	/**
	 * Nginx snippets.
	 */
	public function test_nginx() {
		$this->assertStringContainsString( 'if ($http_x_origin_auth = "K")', Rules::nginx( 'key', 'X-Origin-Auth', 'K', array(), array() ) );
		$ip = Rules::nginx( 'ip', 'X-Origin-Auth', '', array( '104.16.0.0/13' ), array() );
		$this->assertStringContainsString( 'allow 104.16.0.0/13;', $ip );
		$this->assertStringContainsString( 'deny all;', $ip );
	}
}
