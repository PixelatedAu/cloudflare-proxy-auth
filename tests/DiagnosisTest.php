<?php
/**
 * Connection diagnosis, zone lookup errors and the token template link.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock\Tests;

use Pixelated\OriginLock\Cloudflare\ApiClient;
use Pixelated\OriginLock\Cloudflare\Connector;
use Pixelated\OriginLock\Cloudflare\DashboardLinks;
use Pixelated\OriginLock\Errors\ErrorCatalog;
use Pixelated\OriginLock\Errors\OriginLockException;
use Pixelated\OriginLock\KeyManager;
use Pixelated\OriginLock\Scheduler;
use Pixelated\OriginLock\Settings;

/**
 * Tests for telling network, token and permission problems apart.
 */
class DiagnosisTest extends TestCase {

	/**
	 * A token client.
	 */
	private function api(): ApiClient {
		return new ApiClient( 'cfut_' . str_repeat( 'a', 40 ) );
	}

	/**
	 * Run a call and return the exception it throws.
	 *
	 * @param callable $call Call.
	 */
	private function exception( callable $call ): OriginLockException {
		try {
			$call();
		} catch ( OriginLockException $e ) {
			return $e;
		}
		$this->fail( 'No exception thrown.' );
	}

	/**
	 * Index checks by status.
	 *
	 * @param array<int, array<string, string>> $checks Checks.
	 * @return string[]
	 */
	private static function statuses( array $checks ): array {
		return array_column( $checks, 'status' );
	}

	/**
	 * A token that sees no zones at all gets its own error, with the lookups tried.
	 */
	public function test_token_without_zone_read() {
		$this->mock_http( fn() => self::cf_ok( array() ) );
		$e = $this->exception( fn() => $this->api()->find_zone( 'www.example.com' ) );
		$this->assertSame( 'cf_token_sees_no_zones', $e->error_code() );
		$this->assertContains( 'example.com', (array) $e->context()['tried'] );
		$this->assertContains( 'www.example.com', (array) $e->context()['tried'] );
	}

	/**
	 * A token that sees other zones lists them in the error.
	 */
	public function test_zone_not_found_lists_visible_zones() {
		$this->mock_http(
			static function ( $url ) {
				return str_contains( $url, 'name=' ) ? self::cf_ok( array() ) : self::cf_ok(
					array(
						array(
							'id'   => str_repeat( 'b', 32 ),
							'name' => 'other.org',
						),
					)
				);
			}
		);
		$e = $this->exception( fn() => $this->api()->find_zone( 'example.com' ) );
		$this->assertSame( 'cf_zone_not_found', $e->error_code() );
		$this->assertStringContainsString( 'other.org', ErrorCatalog::get( 'cf_zone_not_found', $e->context() )['explanation'] );
	}

	/**
	 * Cloudflare's own message is kept for "Technical details".
	 */
	public function test_technical_details_carry_api_message() {
		$this->mock_http( fn() => self::cf_error( 403, 9109, 'Cannot use the access token from location: 198.51.100.4' ) );
		$e         = $this->exception( fn() => $this->api()->verify() );
		$technical = ErrorCatalog::get( $e->error_code(), $e->context() )['technical'];
		$this->assertNotEmpty( $technical );
		$this->assertStringContainsString( '198.51.100.4', implode( ' ', $technical ) );
		$this->assertStringContainsString( '/user/tokens/verify', implode( ' ', $technical ) );
	}

	/**
	 * Connecting saves the token and zone, creates a key and puts it in the rule.
	 */
	public function test_connect_creates_rule() {
		$zone = str_repeat( 'c', 32 );
		$this->mock_http(
			static function ( $url, $args ) use ( $zone ) {
				if ( str_contains( $url, '/user/tokens/verify' ) ) {
					return self::cf_ok( array( 'status' => 'active' ) );
				}
				if ( str_contains( $url, '/rulesets/phases/' ) ) {
					return 'PUT' === $args['method'] ? self::cf_ok( array( 'id' => 'r1' ) ) : self::cf_error( 404, 10003, 'not found' );
				}
				return self::cf_ok(
					array(
						array(
							'id'   => $zone,
							'name' => 'example.org',
						),
					)
				);
			}
		);
		$result = Connector::connect( 'cfut_' . str_repeat( 'a', 40 ) );
		$this->assertSame( 'example.org', $result['zone'] );
		$this->assertTrue( ApiClient::has_token() );
		$this->assertTrue( KeyManager::has_key() );
		$this->assertTrue( Connector::connected() );
		$this->assertSame( $zone, Settings::get( 'cf_zone_id' ) );
		$puts = array_filter( $this->requests, static fn( $r ) => 'PUT' === $r['args']['method'] );
		$this->assertCount( 1, $puts, 'The rule was created' );
		$this->assertStringContainsString( KeyManager::active(), (string) reset( $puts )['args']['body'] );
	}

	/**
	 * A failed connection keeps nothing, and records which step failed.
	 */
	public function test_connect_failure_saves_nothing() {
		$this->mock_http(
			static function ( $url ) {
				return str_contains( $url, '/user/tokens/verify' ) ? self::cf_ok( array( 'status' => 'active' ) ) : self::cf_ok( array() );
			}
		);
		$e = $this->exception( fn() => Connector::connect( 'cfut_' . str_repeat( 'a', 40 ) ) );
		$this->assertSame( 'cf_token_sees_no_zones', $e->error_code() );
		$this->assertFalse( ApiClient::has_token() );
		$this->assertFalse( KeyManager::has_key() );
		$checks = Scheduler::state( 'cf_diagnosis' )['checks'];
		$this->assertSame( array( 'pass', 'pass', 'fail' ), array_slice( array_column( $checks, 'status' ), 0, 3 ) );
	}

	/**
	 * No network: the first check fails and the rest are skipped.
	 */
	public function test_diagnose_network_failure() {
		$checks = $this->api()->diagnose( 'example.com' );
		$this->assertSame( array( 'fail', 'skip', 'skip', 'skip', 'skip' ), self::statuses( $checks ) );
		$this->assertStringContainsString( 'cURL error 7', $checks[0]['detail'] );
	}

	/**
	 * Network fine, token rejected: the API's message is shown.
	 */
	public function test_diagnose_invalid_token() {
		$this->mock_http( fn() => self::cf_error( 401, 1000, 'Invalid API Token' ) );
		$checks = $this->api()->diagnose( 'example.com' );
		$this->assertSame( array( 'pass', 'fail', 'skip', 'skip', 'skip' ), self::statuses( $checks ) );
		$this->assertStringContainsString( 'Invalid API Token', $checks[1]['detail'] );
	}

	/**
	 * Token valid but missing the zone permission (the case seen in testing).
	 */
	public function test_diagnose_token_cannot_see_zone() {
		$this->mock_http(
			static function ( $url ) {
				if ( str_contains( $url, '/user/tokens/verify' ) ) {
					return self::cf_ok( array( 'status' => 'active' ) );
				}
				return self::cf_ok( array() );
			}
		);
		$checks = $this->api()->diagnose( 'example.com' );
		$this->assertSame( array( 'pass', 'pass', 'fail' ), array_slice( self::statuses( $checks ), 0, 3 ) );
	}

	/**
	 * Everything works.
	 */
	public function test_diagnose_all_pass() {
		$zone = str_repeat( 'd', 32 );
		$this->mock_http(
			static function ( $url ) use ( $zone ) {
				if ( str_contains( $url, '/user/tokens/verify' ) ) {
					return self::cf_ok( array( 'status' => 'active' ) );
				}
				if ( str_contains( $url, '/rulesets/phases/' ) ) {
					return self::cf_ok(
						array(
							'id'    => 'r1',
							'rules' => array(),
						)
					);
				}
				return self::cf_ok(
					array(
						array(
							'id'   => $zone,
							'name' => 'example.com',
						),
					)
				);
			}
		);
		$this->assertSame( array( 'pass', 'pass', 'pass', 'pass' ), array_slice( self::statuses( $this->api()->diagnose( 'example.com' ) ), 0, 4 ) );
	}

	/**
	 * Missing Transform Rules permission is reported on its own line.
	 */
	public function test_diagnose_rules_permission_missing() {
		$this->mock_http(
			static function ( $url ) {
				if ( str_contains( $url, '/user/tokens/verify' ) ) {
					return self::cf_ok( array( 'status' => 'active' ) );
				}
				if ( str_contains( $url, '/rulesets/phases/' ) ) {
					return self::cf_error( 403, 10000, 'Authentication error' );
				}
				return self::cf_ok(
					array(
						array(
							'id'   => str_repeat( 'e', 32 ),
							'name' => 'example.com',
						),
					)
				);
			}
		);
		$checks = $this->api()->diagnose( 'example.com' );
		$this->assertSame( array( 'pass', 'pass', 'pass', 'fail' ), array_slice( self::statuses( $checks ), 0, 4 ) );
		$this->assertStringContainsString( 'Authentication error', $checks[3]['detail'] );
	}

	/**
	 * The pre-filled token link carries both permissions and a name.
	 */
	public function test_token_template_link() {
		$url = DashboardLinks::token_template( 'www.example.com' );
		$this->assertStringStartsWith( 'https://dash.cloudflare.com/profile/api-tokens?', $url );
		wp_parse_str( (string) wp_parse_url( $url, PHP_URL_QUERY ), $query );
		$keys = json_decode( $query['permissionGroupKeys'], true );
		$this->assertSame( array( 'zone', 'zone_transform_rules', 'zone_settings', 'analytics', 'zone_waf', 'zone_security_center_insights' ), array_column( $keys, 'key' ) );
		$this->assertStringContainsString( 'www.example.com', $query['name'] );
	}
}
