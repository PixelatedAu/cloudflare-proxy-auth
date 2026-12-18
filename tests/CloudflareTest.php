<?php
/**
 * Cloudflare API, IP list and transform rule.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock\Tests;

use Pixelated\OriginLock\Cloudflare\ApiClient;
use Pixelated\OriginLock\Cloudflare\IpRanges;
use Pixelated\OriginLock\Cloudflare\TransformRule;
use Pixelated\OriginLock\Errors\OriginLockException;
use Pixelated\OriginLock\Notices;
use Pixelated\OriginLock\Settings;

/**
 * Cloudflare integration tests (HTTP mocked).
 */
class CloudflareTest extends TestCase {

	/**
	 * Run a call and return the error code it throws.
	 *
	 * @param callable $call Call.
	 */
	private function error_code( callable $call ): string {
		try {
			$call();
		} catch ( OriginLockException $e ) {
			return $e->error_code();
		}
		return '';
	}

	/**
	 * API errors map to friendly codes.
	 */
	public function test_api_error_mapping() {
		$api   = new ApiClient( str_repeat( 'a', 40 ) );
		$cases = array(
			'cf_token_invalid'       => self::cf_error( 401, 1000, 'Invalid API Token' ),
			'cf_permission_denied'   => self::cf_error( 403, 10001, 'Unauthorized to access requested resource' ),
			'cf_rate_limited'        => self::cf_error( 429, 971, 'Please wait' ),
			'cf_api_unavailable'     => self::cf_error( 502, 0, 'Bad gateway' ),
			'cf_token_ip_restricted' => self::cf_error( 403, 9109, 'Cannot use the access token from location: 198.51.100.4' ),
			'cf_unexpected_response' => self::response( 400, '<html>proxy</html>' ),
			'cf_api_error'           => self::cf_error( 400, 20217, 'Rule limit reached' ),
			'no_egress'              => new \WP_Error( 'http_request_failed', 'cURL error 7: Failed to connect' ),
			'dns_failure'            => new \WP_Error( 'http_request_failed', 'cURL error 6: Could not resolve host' ),
			'connection_timeout'     => new \WP_Error( 'http_request_failed', 'cURL error 28: Operation timed out' ),
			'ssl_failure'            => new \WP_Error( 'http_request_failed', 'cURL error 60: SSL certificate problem' ),
		);
		foreach ( $cases as $expected => $response ) {
			$this->mock_http(
				static function () use ( $response ) {
					return $response;
				}
			);
			$this->assertSame( $expected, $this->error_code( fn() => $api->get_entrypoint( str_repeat( 'f', 32 ) ) ), $expected );
		}
	}

	/**
	 * The Global API Key and malformed values are refused.
	 */
	public function test_token_format() {
		$this->assertSame( 'cf_token_invalid', $this->error_code( fn() => ApiClient::assert_token_format( str_repeat( 'a1', 18 ) . 'a' ) ) );
		$this->assertSame( 'cf_token_invalid', $this->error_code( fn() => ApiClient::assert_token_format( 'short' ) ) );
		$this->assertSame( '', $this->error_code( fn() => ApiClient::assert_token_format( 'Ab_-' . str_repeat( 'x', 36 ) ) ) );
	}

	/**
	 * Tokens are stored encrypted and read back.
	 */
	public function test_token_storage_is_encrypted() {
		$token = 'Tok_' . str_repeat( 'y', 36 );
		ApiClient::store_token( $token );
		$this->assertStringNotContainsString( $token, (string) get_option( ApiClient::TOKEN_OPTION ) );
		$this->assertTrue( ApiClient::has_token() );
		update_option( ApiClient::TOKEN_OPTION, 'pxol1:' . base64_encode( str_repeat( 'z', 60 ) ) );
		$this->assertSame( 'cf_token_unreadable', $this->error_code( fn() => ApiClient::from_storage() ) );
	}

	/**
	 * Zone lookup walks up from the hostname.
	 */
	public function test_find_zone_walks_parents() {
		$this->mock_http(
			static function ( $url ) {
				if ( false !== strpos( $url, 'name=example.com.au' ) ) {
					return self::cf_ok(
						array(
							array(
								'id'      => str_repeat( 'a', 32 ),
								'name'    => 'example.com.au',
								'account' => array( 'id' => str_repeat( 'c', 32 ) ),
							),
						)
					);
				}
				return self::cf_ok( array() );
			}
		);
		$zone = ( new ApiClient( str_repeat( 'a', 40 ) ) )->find_zone( 'www.shop.example.com.au' );
		$this->assertSame( 'example.com.au', $zone['name'] );
		$this->assertSame( str_repeat( 'c', 32 ), $zone['account'], 'The account, for direct dashboard links' );
		$this->assertCount( 3, $this->requests );
	}

	/**
	 * The rule is created when the zone has no ruleset, added when it has
	 * one without ours, and its expression only names the site's hosts.
	 */
	public function test_transform_rule_sync() {
		Settings::update( array( 'cf_zone_id' => str_repeat( 'b', 32 ) ) );
		$this->mock_http(
			static function ( $url, $args ) {
				return 'GET' === $args['method'] ? self::cf_error( 404, 10003, 'not found' ) : self::cf_ok( array( 'id' => 'rs' ) );
			}
		);
		( new TransformRule( new ApiClient( str_repeat( 'a', 40 ) ) ) )->sync( 'TheKey' );
		$put = end( $this->requests );
		$this->assertSame( 'PUT', $put['args']['method'] );
		$body = json_decode( $put['args']['body'], true );
		$this->assertSame( 'TheKey', $body['rules'][0]['action_parameters']['headers']['X-Origin-Auth']['value'] );
		$this->assertSame( '(http.host in {"example.org" "www.example.org"})', $body['rules'][0]['expression'] );

		$this->requests = array();
		$this->mock_http(
			static function ( $url, $args ) {
				return 'GET' === $args['method']
					? self::cf_ok(
						array(
							'id'    => 'rs',
							'rules' => array(
								array(
									'id'  => 'other',
									'ref' => 'someone-else',
								),
							),
						)
					)
					: self::cf_ok( array( 'id' => 'rs' ) );
			}
		);
		( new TransformRule( new ApiClient( str_repeat( 'a', 40 ) ) ) )->sync( 'TheKey' );
		$post = end( $this->requests );
		$this->assertSame( 'POST', $post['args']['method'] );
		$this->assertStringEndsWith( '/rulesets/rs/rules', $post['url'] );
	}

	/**
	 * Expression quoting.
	 */
	public function test_expression() {
		$this->assertSame( 'true', TransformRule::expression( array() ) );
		$this->assertSame( '(http.host in {"a.com" "www.a.com"})', TransformRule::expression( array( 'a.com', 'www.a.com' ) ) );
	}

	/**
	 * Without a stored list, the bundled snapshot is used.
	 */
	public function test_bundled_ranges_used_by_default() {
		$current = IpRanges::current();
		$this->assertSame( 'bundled', $current['source'] );
		$this->assertTrue( IpRanges::contains( '173.245.48.1' ) );
		$this->assertFalse( IpRanges::contains( '8.8.8.8' ) );
		$this->assertTrue( IpRanges::is_stale() );
	}

	/**
	 * Refresh uses the JSON API and applies small changes.
	 */
	public function test_refresh_from_api() {
		$bundled = IpRanges::bundled();
		$v4      = array_merge( $bundled['v4'], array( '198.18.0.0/24' ) );
		$this->mock_http(
			static function () use ( $v4, $bundled ) {
				return self::cf_ok(
					array(
						'ipv4_cidrs' => $v4,
						'ipv6_cidrs' => $bundled['v6'],
					)
				);
			}
		);
		$result = IpRanges::refresh();
		$this->assertTrue( $result['changed'] );
		$this->assertSame( array( '198.18.0.0/24' ), $result['added'] );
		$this->assertSame( 'cloudflare', IpRanges::current()['source'] );
		$this->assertFalse( IpRanges::is_stale() );
	}

	/**
	 * When the API fails, the plain text lists are used.
	 */
	public function test_refresh_falls_back_to_text_lists() {
		$bundled = IpRanges::bundled();
		$this->mock_http(
			static function ( $url ) use ( $bundled ) {
				if ( false !== strpos( $url, 'api.cloudflare.com' ) ) {
					return self::response( 500, 'oops' );
				}
				return self::response( 200, implode( "\n", false !== strpos( $url, 'ips-v4' ) ? $bundled['v4'] : $bundled['v6'] ) . "\n" );
			}
		);
		$result = IpRanges::refresh();
		$this->assertFalse( $result['changed'] );
		$this->assertSame( 'cloudflare', IpRanges::current()['source'] );
	}

	/**
	 * Implausible lists are rejected; drastic changes wait for approval.
	 */
	public function test_validation_and_drastic_change() {
		$this->assertSame( 'ip_list_invalid', $this->error_code( fn() => IpRanges::validate( array( '0.0.0.0/0' ), array( '::/0' ) ) ) );
		$this->assertSame( 'ip_list_invalid', $this->error_code( fn() => IpRanges::validate( array( '10.0.0.0/8', '1.0.0.0/24', '2.0.0.0/24', '3.0.0.0/24', '4.0.0.0/24' ), array( '2400:cb00::/32', '2606:4700::/32', '2803:f800::/32' ) ) ) );

		$v4     = array( '1.1.1.0/24', '1.0.0.0/24', '5.5.5.0/24', '6.6.6.0/24', '7.7.7.0/24' );
		$v6     = array( '2400:cb00::/32', '2606:4700::/32', '2803:f800::/32' );
		$result = IpRanges::apply( $v4, $v6, false );
		$this->assertTrue( $result['pending'] );
		$this->assertSame( 'bundled', IpRanges::current()['source'], 'The old list stays in use' );
		$this->assertArrayHasKey( 'ip_list_large_change', Notices::all() );
		$this->assertTrue( IpRanges::accept_pending() );
		$this->assertSame( $v4, IpRanges::current()['v4'] );
	}

	/**
	 * A failed download records a notice and keeps the current list.
	 */
	public function test_refresh_failure_keeps_list() {
		$this->assertSame( 'no_egress', $this->error_code( fn() => IpRanges::refresh() ) );
		$this->assertArrayHasKey( 'ip_list_fetch_failed', Notices::all() );
		$this->assertSame( 'bundled', IpRanges::current()['source'] );
	}
}
