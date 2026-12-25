<?php
/**
 * Cloudflare activity: reading counts and events, Ray ID lookup, explanations.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock\Tests;

use Pixelated\OriginLock\Abilities;
use Pixelated\OriginLock\Cloudflare\Activity;
use Pixelated\OriginLock\Cloudflare\ApiClient;
use Pixelated\OriginLock\Cloudflare\BlockExplainer;
use Pixelated\OriginLock\Cloudflare\DashboardLinks;
use Pixelated\OriginLock\Errors\OriginLockException;
use Pixelated\OriginLock\KeyManager;
use Pixelated\OriginLock\Settings;
use Pixelated\OriginLock\Support\Store;

/**
 * Tests for Activity, BlockExplainer and ApiClient::graphql().
 */
class ActivityTest extends TestCase {

	private const ZONE = 'ffffffffffffffffffffffffffffffff';

	/**
	 * Connect to a zone without talking to Cloudflare.
	 */
	private function connect(): void {
		KeyManager::create_pending();
		KeyManager::promote_pending( 'test' );
		ApiClient::store_token( str_repeat( 'a', 40 ) );
		Settings::update(
			array(
				'key_source'   => Settings::KEY_SOURCE_API,
				'cf_zone_id'   => self::ZONE,
				'cf_zone_name' => 'example.org',
			)
		);
	}

	/**
	 * A GraphQL answer.
	 *
	 * @param array<string, mixed> $zone   What the zone node holds.
	 * @param array<int, mixed>    $errors GraphQL errors.
	 */
	private static function graphql( array $zone, array $errors = array() ): array {
		return self::response(
			200,
			array(
				'data'   => $errors ? null : array( 'viewer' => array( 'zones' => array( $zone ) ) ),
				'errors' => $errors ? $errors : null,
			)
		);
	}

	/**
	 * A firewall event row.
	 *
	 * @param string $path   Path.
	 * @param string $rule   Rule.
	 * @param string $action Action.
	 * @param int    $weight Sample interval.
	 */
	private static function row( string $path, string $rule = '', string $action = 'block', int $weight = 1 ): array {
		return array(
			'rayName'                     => '8f2a1b3c4d5e6f70',
			'datetime'                    => gmdate( 'Y-m-d\TH:i:s\Z', time() - HOUR_IN_SECONDS ),
			'action'                      => $action,
			'source'                      => 'firewallManaged',
			'description'                 => $rule,
			'clientRequestHTTPMethodName' => 'GET',
			'clientRequestPath'           => $path,
			'clientCountryName'           => 'AU',
			'sampleInterval'              => $weight,
		);
	}

	/**
	 * A refresh stores exact counts and events, and asks for no IP addresses.
	 */
	public function test_refresh_stores_counts_and_events() {
		$this->connect();
		$this->mock_http(
			fn() => self::graphql(
				array(
					'day'         => array(
						array(
							'count'      => 900,
							'dimensions' => array( 'securityAction' => '' ),
						),
						array(
							'count'      => 40,
							'dimensions' => array( 'securityAction' => 'block' ),
						),
						array(
							'count'      => 5,
							'dimensions' => array( 'securityAction' => 'managed_challenge' ),
						),
						array(
							'count'      => 3,
							'dimensions' => array( 'securityAction' => 'challenge_solved' ),
						),
					),
					'week'        => array(
						array(
							'count'      => 200,
							'dimensions' => array( 'securityAction' => 'block' ),
						),
					),
					'events'      => array( self::row( '/wp-config.php.bak' ) ),
					'hours'       => array(
						array(
							'count'      => 7,
							'dimensions' => array( 'datetimeHour' => gmdate( 'Y-m-d\\TH:00:00\\Z', time() - HOUR_IN_SECONDS ) ),
						),
					),
					'managed'     => array(
						array(
							'count'      => 4,
							'dimensions' => array( 'datetimeHour' => gmdate( 'Y-m-d\\TH:00:00\\Z', time() - HOUR_IN_SECONDS ) ),
						),
					),
					'jschallenge' => array(
						array(
							'count'      => 2,
							'dimensions' => array( 'datetimeHour' => gmdate( 'Y-m-d\\TH:00:00\\Z', time() - HOUR_IN_SECONDS ) ),
						),
					),
				)
			)
		);

		$snapshot = Activity::refresh();
		$this->assertSame( array( 7 ), array_values( $snapshot['hours'] ) );
		$this->assertSame( array( 6 ), array_values( $snapshot['challenge_hours'] ), 'Challenge kinds added up per hour' );
		$this->assertSame( time() - WEEK_IN_SECONDS, $snapshot['challenge_since'] );
		$this->assertSame( 6, array_sum( array_filter( (array) Activity::daily_challenges() ) ) );
		$this->assertStringContainsString( 'securityAction: \\"managed_challenge\\"', end( $this->requests )['args']['body'] );
		$this->assertSame( time() - WEEK_IN_SECONDS, $snapshot['since'] );
		$this->assertStringContainsString( 'securityAction: \\"block\\"', end( $this->requests )['args']['body'] );

		$this->assertSame( '', $snapshot['error'] );
		$this->assertSame(
			array(
				'blocked'    => 40,
				'challenged' => 5,
				'total'      => 948,
			),
			$snapshot['day']
		);
		$this->assertSame( 200, $snapshot['week']['blocked'] );
		$this->assertSame( '/wp-config.php.bak', $snapshot['events'][0]['path'] );
		$this->assertSame( $snapshot, Activity::last() );

		$request = end( $this->requests );
		$this->assertStringEndsWith( '/client/v4/graphql', $request['url'] );
		$this->assertStringNotContainsString( 'clientIP', $request['args']['body'] );
		$this->assertSame( self::ZONE, json_decode( $request['args']['body'], true )['variables']['zone'] );

		// Fresh for 15 minutes: no second request.
		$count = count( $this->requests );
		Activity::refresh_if_stale();
		$this->assertCount( $count, $this->requests );
	}

	/**
	 * A token without Analytics Read is told apart, and earlier numbers are kept.
	 */
	public function test_missing_permission() {
		$this->connect();
		Store::set(
			Activity::OPTION,
			array(
				'zone_id' => self::ZONE,
				'time'    => time() - HOUR_IN_SECONDS,
				'fetched' => time() - HOUR_IN_SECONDS,
				'day'     => array(
					'blocked'    => 7,
					'challenged' => 0,
					'total'      => 10,
				),
			)
		);
		$this->mock_http( fn() => self::graphql( array(), array( array( 'message' => 'not authorized for that account' ) ) ) );

		$snapshot = Activity::refresh();

		$this->assertSame( 'no_permission', $snapshot['error'] );
		$this->assertSame( 7, $snapshot['day']['blocked'] );

		// The hourly task does not keep asking while the permission is missing.
		$count = count( $this->requests );
		Store::set( Activity::OPTION, array_merge( $snapshot, array( 'time' => time() - HOUR_IN_SECONDS ) ) );
		Activity::scheduled_refresh();
		$this->assertCount( $count, $this->requests );
	}

	/**
	 * GraphQL problems map to the catalogue.
	 */
	public function test_graphql_errors() {
		$api   = new ApiClient( str_repeat( 'a', 40 ) );
		$cases = array(
			'cf_rate_limited'    => self::graphql( array(), array( array( 'message' => 'rate limiter budget depleted, try again after 5 minutes' ) ) ),
			'cf_api_error'       => self::graphql( array(), array( array( 'message' => 'unknown field "foo"' ) ) ),
			'cf_token_invalid'   => self::response( 401, array( 'errors' => array() ) ),
			'cf_api_unavailable' => self::response( 502, 'Bad gateway' ),
		);
		foreach ( $cases as $code => $answer ) {
			$this->mock_http( fn() => $answer );
			try {
				$api->graphql( '{ viewer { zones { zoneTag } } }', array(), 'test' );
				$this->fail( 'No error for ' . $code );
			} catch ( OriginLockException $e ) {
				$this->assertSame( $code, $e->error_code() );
			}
		}
	}

	/**
	 * The snapshot belongs to one domain and goes with the token.
	 */
	public function test_snapshot_is_per_domain_and_forgotten() {
		$this->connect();
		Store::set(
			Activity::OPTION,
			array(
				'zone_id' => 'another',
				'time'    => time(),
			)
		);
		$this->assertNull( Activity::last() );

		Store::set(
			Activity::OPTION,
			array(
				'zone_id' => self::ZONE,
				'time'    => time(),
			)
		);
		$this->assertNotNull( Activity::last() );
		ApiClient::forget_token();
		$this->assertNull( Activity::last() );
		$this->assertContains( Activity::OPTION, Store::all_names() );
	}

	/**
	 * Not connected: nothing is asked.
	 */
	public function test_not_connected() {
		$this->assertFalse( Activity::available() );
		$this->assertNull( Activity::refresh() );
		Activity::scheduled_refresh();
		$this->assertSame( array(), $this->requests );
	}

	/**
	 * Ray IDs are found in what people paste.
	 */
	public function test_parse_ray() {
		$this->assertSame( '8f2a1b3c4d5e6f70', BlockExplainer::parse_ray( 'Cloudflare Ray ID: 8F2A1B3C4D5E6F70 • Your IP: Click to reveal' ) );
		$this->assertSame( '8f2a1b3c4d5e6f70', BlockExplainer::parse_ray( '8f2a1b3c4d5e6f70-SYD' ) );
		$this->assertNull( BlockExplainer::parse_ray( '8f2a1b3c4d5e6f' ) );
		$this->assertNull( BlockExplainer::parse_ray( '8f2a1b3c4d5e6f70aa' ) );
		$this->assertNull( BlockExplainer::parse_ray( 'hello' ) );
	}

	/**
	 * Paths and kinds for a WordPress site.
	 */
	public function test_kinds() {
		$this->assertSame( 'login', BlockExplainer::part( '/wp-login.php' ) );
		$this->assertSame( 'uploads', BlockExplainer::part( '/wp-admin/async-upload.php' ) );
		$this->assertSame( 'api', BlockExplainer::part( '/wp-admin/admin-ajax.php' ) );
		$this->assertSame( 'api', BlockExplainer::part( '/blog/wp-json/wp/v2/posts' ) );
		$this->assertSame( 'admin', BlockExplainer::part( '/wp-admin/post.php' ) );
		$this->assertSame( 'page', BlockExplainer::part( '/about/' ) );

		$this->assertSame( BlockExplainer::KIND_PROBES, BlockExplainer::kind( '/wp-config.php', '' ) );
		$this->assertSame( BlockExplainer::KIND_PROBES, BlockExplainer::kind( '/.env', '' ) );
		$this->assertSame( BlockExplainer::KIND_PROBES, BlockExplainer::kind( '/backup.zip', '' ) );
		$this->assertSame( BlockExplainer::KIND_SITE, BlockExplainer::kind( '/wp-admin/async-upload.php', 'SQL injection' ) );
		$this->assertSame( BlockExplainer::KIND_ATTACKS, BlockExplainer::kind( '/', 'React - RCE - CVE:CVE-2025-55182' ) );
		$this->assertSame( BlockExplainer::KIND_OTHER, BlockExplainer::kind( '/shop/', 'Rate limit' ) );
	}

	/**
	 * Shares are weighted by Cloudflare's sample interval and leave out
	 * requests that were not stopped.
	 */
	public function test_summary() {
		$events  = array_map(
			array( Activity::class, 'event' ),
			array(
				self::row( '/wp-config.php', '', 'block', 3 ),
				self::row( '/wp-login.php', 'Rate limit', 'managed_challenge', 1 ),
				self::row( '/', 'Log only', 'log', 50 ),
				self::row( '/wp-login.php', 'Rate limit', 'challenge_solved', 50 ),
			)
		);
		$summary = Activity::summary( $events );

		$this->assertSame( 4, $summary['weight'] );
		$this->assertSame( 2, $summary['sampled'] );
		$this->assertSame( 3, $summary['kinds'][ BlockExplainer::KIND_PROBES ] );
		$this->assertSame( 1, $summary['kinds'][ BlockExplainer::KIND_SITE ] );
		$this->assertSame( '/wp-config.php', $summary['paths'][0]['key'] );
		$this->assertSame( 'AU', $summary['countries'][0]['key'] );
		$this->assertSame( 4, $summary['countries'][0]['weight'] );
		$this->assertSame( BlockExplainer::source_name( 'firewallManaged' ), $summary['rules'][0]['key'] );
	}

	/**
	 * Repeats of the same request, blocked the same way within minutes, share a row.
	 */
	public function test_repeats() {
		$at     = static function ( string $ray, int $ago, string $path = '/', string $rule = 'RCE' ): array {
			$event         = Activity::event( self::row( $path, $rule ) );
			$event['ray']  = $ray;
			$event['time'] = time() - $ago;
			return $event;
		};
		$groups = Activity::repeats(
			array(
				$at( 'a1', 100 ),
				$at( 'a3', 160 ),
				$at( 'x1', 130, '/other' ),
				$at( 'a2', 120 ),
				$at( 'r1', 140, '/', 'Other rule' ),
				$at( 'a4', 160 + 11 * MINUTE_IN_SECONDS ),
			)
		);

		$this->assertSame( array( 'a1', 'x1', 'r1', 'a4' ), array_column( $groups, 'ray' ) );
		$this->assertSame( array( 'a1', 'a2', 'a3' ), $groups[0]['rays'], 'Interleaved repeats still fold, newest first' );
		$this->assertSame( 3, $groups[0]['count'] );
		$this->assertSame( time() - 160, $groups[0]['first'] );
		$this->assertSame( 1, $groups[1]['count'], 'A different address is another row' );
		$this->assertSame( 1, $groups[2]['count'], 'A different rule is another row' );
		$this->assertSame( 1, $groups[3]['count'], 'More than ten minutes apart is another row' );
		$this->assertCount( 4, Activity::summary( array( $at( 'a1', 100 ), $at( 'a2', 120 ), $at( 'x1', 130, '/other' ), $at( 'r1', 140, '/', 'Other rule' ), $at( 'a4', 900 ) ) )['repeats'] );
	}

	/**
	 * Hourly block counts build up a history: re-read hours keep the larger
	 * count, old hours drop off, and days are the site's own calendar days.
	 */
	public function test_hour_history_and_days() {
		$now   = time();
		$hour  = $now - $now % HOUR_IN_SECONDS;
		$row   = static fn( int $time, int $count ) => array(
			'count'      => $count,
			'dimensions' => array( 'datetimeHour' => gmdate( 'Y-m-d\TH:i:s\Z', $time ) ),
		);
		$hours = Activity::merge_hours(
			array(
				$hour - 20 * DAY_IN_SECONDS => 9,
				$hour - DAY_IN_SECONDS      => 5,
			),
			array( $row( $hour - DAY_IN_SECONDS, 3 ), $row( $hour, 4 ), array( 'junk' ) ),
			$now
		);
		$this->assertSame(
			array(
				$hour - DAY_IN_SECONDS => 5,
				$hour                  => 4,
			),
			$hours
		);

		update_option( 'timezone_string', 'Australia/Sydney' );
		$days = Activity::by_day( $hours, $now - 3 * DAY_IN_SECONDS, 14 );
		$this->assertCount( 14, $days );
		$this->assertSame( wp_date( 'Y-m-d', $now ), array_key_last( $days ) );
		$this->assertSame( 4, $days[ wp_date( 'Y-m-d', $hour ) ] );
		$this->assertNull( reset( $days ), 'Before the history began: unknown, not zero' );
		$this->assertSame( 9, array_sum( array_filter( $days ) ) );
		update_option( 'timezone_string', '' );

		$this->assertNull( Activity::daily_blocks(), 'No snapshot yet' );
	}

	/**
	 * A lookup searches short windows first and explains what it finds.
	 */
	public function test_lookup_ray() {
		$this->connect();
		$calls = 0;
		$this->mock_http(
			function () use ( &$calls ) {
				++$calls;
				return 2 === $calls
					? self::graphql(
						array(
							'event'   => array( self::row( '/wp-admin/async-upload.php', 'WordPress - Dangerous file upload' ) ),
							'request' => array(),
						)
					)
					: self::graphql(
						array(
							'event'   => array(),
							'request' => array(),
						)
					);
			}
		);

		$result = Activity::lookup_ray( 'Ray ID: 8f2a1b3c4d5e6f70-SYD' );

		$this->assertSame( 2, $calls );
		$this->assertTrue( $result['found'] );
		$vars = json_decode( $this->requests[1]['args']['body'], true )['variables'];
		$this->assertSame( '8f2a1b3c4d5e6f70', $vars['ray'] );
		$this->assertEqualsWithDelta( 21 * DAY_IN_SECONDS, strtotime( $vars['to'] ) - strtotime( $vars['from'] ) + 7 * DAY_IN_SECONDS, 5, 'Second window is 7 to 21 days back' );

		$verdict = Activity::explain( $result );
		$this->assertStringContainsString( 'Blocked by Cloudflare® Managed Rules', $verdict['headline'] );
		$this->assertStringContainsString( 'skips the managed rules for this path', $verdict['advice'] );
		$this->assertSame( 'uploads', BlockExplainer::part( $verdict['path'] ) );

		// Not found anywhere: three windows, then an honest answer.
		$calls  = 10;
		$result = Activity::lookup_ray( '0123456789abcdef' );
		$this->assertSame( 13, $calls );
		$this->assertFalse( $result['found'] );
		$this->assertStringContainsString( 'no record', Activity::explain( $result )['headline'] );
	}

	/**
	 * The pop-up's lookup answers with the result as HTML, only with a valid
	 * nonce, and the page carries the pop-up and the Ray ID links it steps through.
	 */
	public function test_lookup_by_ajax() {
		// phpcs:disable WordPress.Security.NonceVerification.Missing -- Test fixture: the handler checks the nonce.
		$this->connect();
		$this->mock_http(
			static fn() => self::graphql(
				array(
					'event'   => array( self::row( '/wp-login.php', 'Login rule' ) ),
					'request' => array(),
				)
			)
		);
		wp_set_current_user( self::factory()->user->create( array( 'role' => 'administrator' ) ) );
		add_filter( 'wp_doing_ajax', '__return_true' );
		add_filter(
			'wp_die_ajax_handler',
			static fn() => static function () {
				throw new \RuntimeException( 'done' );
			}
		);
		$ask = static function ( string $nonce ): string {
			$_POST    = array(
				'_pxol_nonce' => $nonce,
				'ray'         => '8f2a1b3c4d5e6f70-SYD',
			);
			$_REQUEST = $_POST;
			ob_start();
			try {
				\Pixelated\OriginLock\Admin\Actions::lookup_ray_ajax();
			} catch ( \RuntimeException $e ) {
				unset( $e );
			}
			return (string) ob_get_clean();
		};

		$json = json_decode( $ask( wp_create_nonce( 'pxol_lookup_ray' ) ), true );
		$this->assertTrue( $json['success'] );
		$this->assertStringContainsString( 'pxol-ray-result', $json['data']['html'] );
		$this->assertStringContainsString( '8f2a1b3c4d5e6f70', $json['data']['html'] );
		$this->assertStringContainsString( 'Open this event in Cloudflare', $json['data']['html'] );

		$asked = count( $this->requests );
		$json  = json_decode( $ask( 'bad' ), true );
		$this->assertFalse( $json['success'] );
		$this->assertSame( $asked, count( $this->requests ), 'Nothing asked without a valid nonce' );
		$_POST    = array();
		$_REQUEST = array();
		// phpcs:enable
	}

	/**
	 * Lookups link straight to the event in Cloudflare's Security Events.
	 * Sites connected before the account was saved ask Cloudflare once.
	 */
	public function test_event_link() {
		$this->connect();
		$account = str_repeat( 'b', 32 );
		$this->mock_http(
			static fn( $url ) => str_ends_with( $url, '/zones/' . self::ZONE )
				? self::cf_ok(
					array(
						'id'      => self::ZONE,
						'account' => array( 'id' => $account ),
					)
				)
				: self::cf_error( 404, 7003, 'unexpected' )
		);

		$this->assertSame(
			'https://dash.cloudflare.com/' . $account . '/example.org/security/analytics/events?ray-id=8f2a1b3c4d5e6f70',
			DashboardLinks::event_url( '8F2A1B3C4D5E6F70' )
		);
		$this->assertSame( $account, Settings::get( 'cf_account_id' ) );
		DashboardLinks::event_url( '8f2a1b3c4d5e6f70' );
		$this->assertCount( 1, $this->requests, 'Asked once, then saved' );

		$this->assertSame( DashboardLinks::url( DashboardLinks::SECURITY_EVENTS ), DashboardLinks::event_url( 'not-a-ray' ) );

		// Without the account (and after a failed try), the general page; not asked again the same day.
		Settings::update( array( 'cf_account_id' => '' ) );
		\Pixelated\OriginLock\Scheduler::set_state( 'cf_account_lookup', time() );
		$this->assertSame( DashboardLinks::url( DashboardLinks::SECURITY_EVENTS ), DashboardLinks::event_url( '8f2a1b3c4d5e6f70' ) );
		$this->assertCount( 1, $this->requests );
	}

	/**
	 * Requests Cloudflare passed on are explained as not blocked by Cloudflare.
	 */
	public function test_explain_passed_requests() {
		$request = static fn( int $status ) => array(
			'found'   => true,
			'event'   => null,
			'request' => array(
				'time'    => time(),
				'action'  => '',
				'source'  => '',
				'status'  => $status,
				'method'  => 'POST',
				'path'    => '/wp-admin/admin-ajax.php',
				'country' => 'AU',
			),
		);
		$this->assertStringContainsString( 'this site blocked it', Activity::explain( $request( 403 ) )['headline'] );
		$this->assertStringContainsString( 'HTTP 502', Activity::explain( $request( 502 ) )['headline'] );
		$this->assertStringContainsString( 'HTTP 200', Activity::explain( $request( 200 ) )['headline'] );

		// Feature names read naturally mid-sentence.
		$custom = array(
			'found'   => true,
			'event'   => array(
				'action' => 'block',
				'source' => 'firewallCustom',
				'path'   => '/wp-login.php',
			),
			'request' => null,
		);
		$this->assertSame( 'Blocked by one of your custom rules.', Activity::explain( $custom )['headline'] );
	}

	/**
	 * A malformed Ray ID is refused before asking Cloudflare.
	 */
	public function test_invalid_ray() {
		$this->connect();
		$this->expectException( OriginLockException::class );
		try {
			Activity::lookup_ray( 'not a ray' );
		} finally {
			$this->assertSame( array(), $this->requests );
		}
	}

	/**
	 * A tab of the Origin Lock dashboard, as HTML.
	 *
	 * @param string $tab Tab.
	 */
	private static function tab( string $tab ): string {
		$_GET['tab'] = $tab;
		ob_start();
		\Pixelated\OriginLock\Admin\Admin::render_dashboard();
		unset( $_GET['tab'] );
		return (string) ob_get_clean();
	}

	/**
	 * An account that may not read one of the extra fields still gets its
	 * events, and the fields are left out for a week.
	 */
	public function test_extra_fields_refused() {
		$this->connect();
		$this->mock_http(
			fn( $url, $args ) => str_contains( (string) $args['body'], 'userAgent' )
				? self::graphql( array(), array( array( 'message' => 'unknown field "userAgent"' ) ) )
				: self::graphql( array( 'events' => array( self::row( '/.env' ) ) ) )
		);
		$snapshot = Activity::refresh();
		$this->assertSame( '', $snapshot['error'] );
		$this->assertSame( '/.env', $snapshot['events'][0]['path'] );
		$this->assertCount( 2, $this->requests );
		Activity::refresh();
		$this->assertCount( 3, $this->requests, 'Not asked for again' );
	}

	/**
	 * The 7 days before the last 7 are known once the history reaches them.
	 */
	public function test_week_before() {
		$now  = 1766200000;
		$hour = $now - $now % HOUR_IN_SECONDS;
		$snap = array(
			'hours'           => array(
				$hour - DAY_IN_SECONDS      => 5,
				$hour - 8 * DAY_IN_SECONDS  => 30,
				$hour - 15 * DAY_IN_SECONDS => 99,
			),
			'since'           => $now - 2 * WEEK_IN_SECONDS,
			'challenge_hours' => array( $hour - 8 * DAY_IN_SECONDS => 3 ),
			'challenge_since' => $now - WEEK_IN_SECONDS,
		);
		$this->assertSame(
			array(
				'blocked'    => 30,
				'challenged' => null,
			),
			Activity::week_before( $snap, $now )
		);
		$this->assertStringContainsString( '10% more', \Pixelated\OriginLock\Admin\Dashboard::compared( 33, 30 ) );
		$this->assertStringContainsString( '50% fewer', \Pixelated\OriginLock\Admin\Dashboard::compared( 15, 30 ) );
		$this->assertStringContainsString( 'same', \Pixelated\OriginLock\Admin\Dashboard::compared( 30, 30 ) );
	}

	/**
	 * Every tab opens for people who manage the plugin, connected or not,
	 * and Overview never asks Cloudflare.
	 */
	public function test_tabs() {
		wp_set_current_user( self::factory()->user->create( array( 'role' => 'administrator' ) ) );
		foreach ( array( 'overview', 'activity', 'trends', 'checks', 'help', 'nonsense' ) as $tab ) {
			$html = self::tab( $tab );
			$this->assertStringNotContainsString( 'Something went wrong', $html, $tab );
			$this->assertSame( 1, substr_count( $html, 'aria-current="page"' ), $tab );
		}
		$this->assertStringContainsString( 'Not available', self::tab( 'overview' ) );
		$this->assertStringContainsString( 'Connect to Cloudflare', self::tab( 'activity' ) );
		$this->connect();
		self::tab( 'overview' );
		$this->assertSame( array(), $this->requests );
	}

	/**
	 * The page renders counts, kinds and a lookup without errors.
	 */
	public function test_page_renders() {
		$this->connect();
		Store::set(
			Activity::OPTION,
			array(
				'zone_id' => self::ZONE,
				'zone'    => 'example.org',
				'time'    => time(),
				'fetched' => time(),
				'error'   => '',
				'detail'  => '',
				'day'     => array(
					'blocked'    => 19,
					'challenged' => 0,
					'total'      => 4000,
				),
				'week'    => array(
					'blocked'    => 235,
					'challenged' => 2,
					'total'      => 40123,
				),
				'events'  => array(
					Activity::event( self::row( '/wp-config.php' ) ),
					array( 'ray' => 'aaaa000000000002' ) + Activity::event( self::row( '/wp-config.php' ) ),
					array( 'ray' => 'aaaa000000000003' ) + Activity::event( self::row( '/wp-config.php' ) ),
				),
			)
		);
		wp_set_current_user( self::factory()->user->create( array( 'role' => 'administrator' ) ) );
		$html = self::tab( 'activity' ) . self::tab( 'trends' );

		$this->assertStringContainsString( 'Blocked by Cloudflare®, last 7 days', $html );
		$this->assertStringContainsString( '235', $html );
		$this->assertStringContainsString( 'Probes for private files', $html );
		$this->assertStringContainsString( '/wp-config.php', $html );
		$this->assertStringNotContainsString( 'Something went wrong', $html );
		$this->assertStringContainsString( '<dialog class="pxol-ray-dialog"', $html );
		$this->assertStringContainsString( 'class="pxol-ray-link" data-pxol-ray="', $html );
		$this->assertStringContainsString( 'data-pxol-nonce="', $html );
		$this->assertStringContainsString( '3 times in a row', $html );
		$this->assertStringContainsString( 'and 2 more', $html );
		$this->assertMatchesRegularExpression( '/data-pxol-rays="8f2a1b3c4d5e6f70 aaaa000000000002 aaaa000000000003"/', $html );
		$this->assertSame( array(), $this->requests, 'A fresh snapshot is not read again' );
	}

	/**
	 * The abilities return the activity and lookups, read-only.
	 */
	public function test_abilities() {
		if ( ! function_exists( 'wp_get_ability' ) ) {
			$this->markTestSkipped( 'The Abilities API needs WordPress 6.9 or later.' );
		}
		$this->assertTrue( wp_get_ability( Abilities::GET_ACTIVITY )->get_meta_item( 'annotations' )['readonly'] );
		$this->assertTrue( wp_get_ability( Abilities::LOOKUP_RAY )->get_meta_item( 'annotations' )['readonly'] );

		wp_set_current_user( self::factory()->user->create( array( 'role' => 'administrator' ) ) );
		$this->assertSame( 'not_connected', wp_get_ability( Abilities::GET_ACTIVITY )->execute()['error'] );

		$this->connect();
		$this->mock_http(
			fn() => self::graphql(
				array(
					'day'    => array(),
					'week'   => array(),
					'events' => array( self::row( '/.env' ) ),
				)
			)
		);
		$activity = wp_get_ability( Abilities::GET_ACTIVITY )->execute();
		$this->assertSame( '', $activity['error'] );
		$this->assertSame( '/.env', $activity['top_paths'][0]['path'] );
		$this->assertEquals( 100, $activity['top_paths'][0]['share'] );

		$bad = wp_get_ability( Abilities::LOOKUP_RAY )->execute( array( 'ray_id' => 'zzzzzzzzzzzzzzzzzz' ) );
		$this->assertWPError( $bad );
		$this->assertSame( 'pxol_ray_id_invalid', $bad->get_error_code() );
	}

	/**
	 * Administrators who do not manage the plugin see Cloudflare activity
	 * read-only, as the only menu item, with who manages the plugin; the
	 * dashboard widget shows them the blocks and the chart.
	 */
	public function test_other_administrators_read_only() {
		$this->connect();
		Store::set(
			'pxol_activity',
			array(
				'zone_id' => self::ZONE,
				'zone'    => 'example.org',
				'time'    => time(),
				'fetched' => time(),
				'error'   => '',
				'detail'  => '',
				'day'     => array(
					'blocked'    => 19,
					'challenged' => 0,
					'total'      => 4000,
				),
				'week'    => array(
					'blocked'    => 235,
					'challenged' => 2,
					'total'      => 40123,
				),
				'events'  => array( Activity::event( self::row( '/wp-config.php' ) ) ),
			)
		);
		$manager = self::factory()->user->create(
			array(
				'role'       => 'administrator',
				'first_name' => 'Jane',
				'last_name'  => 'Citizen',
			)
		);
		$other   = self::factory()->user->create( array( 'role' => 'administrator' ) );
		$editor  = self::factory()->user->create( array( 'role' => 'editor' ) );

		wp_set_current_user( $other );
		$this->assertFalse( \Pixelated\OriginLock\Access::viewer(), 'Not restricted: every administrator manages it' );

		Settings::update( array( 'access_users' => array( $manager ) ) );
		$this->assertTrue( \Pixelated\OriginLock\Access::viewer() );
		wp_set_current_user( $editor );
		$this->assertFalse( \Pixelated\OriginLock\Access::viewer(), 'Not an administrator' );
		wp_set_current_user( $manager );
		$this->assertFalse( \Pixelated\OriginLock\Access::viewer(), 'Manages it' );

		// The page.
		wp_set_current_user( $other );
		$html = self::tab( 'activity' ) . self::tab( 'trends' );
		$this->assertStringContainsString( 'Origin Lock is managed by Jane Citizen.', $html );
		$this->assertStringContainsString( '235', $html );
		$this->assertStringContainsString( 'Blocked and challenged, last 14 days', $html );
		$this->assertStringNotContainsString( 'tab=checks', $html );
		$this->assertStringContainsString( 'class="pxol-ray-link"', $html );
		$this->assertStringNotContainsString( 'pxol_refresh_activity', $html );
		$this->assertStringNotContainsString( 'Security Events in Cloudflare', $html );

		wp_set_current_user( $manager );
		$html = self::tab( 'activity' ) . self::tab( 'trends' );
		$this->assertStringNotContainsString( 'is managed by', $html );
		$this->assertStringContainsString( 'pxol_refresh_activity', $html );
		$this->assertStringContainsString( 'Security Events in Cloudflare', $html );
		$this->assertStringContainsString( 'Blocked and challenged, last 14 days', $html );

		// The menu: one item, the activity page.
		global $menu, $submenu;
		$menu    = array(); // phpcs:ignore WordPress.WP.GlobalVariablesOverride.Prohibited -- Test.
		$submenu = array(); // phpcs:ignore WordPress.WP.GlobalVariablesOverride.Prohibited -- Test.
		wp_set_current_user( $other );
		\Pixelated\OriginLock\Admin\Admin::menu();
		$items = array_values( array_filter( $menu, static fn( $item ) => false !== strpos( (string) $item[2], 'pxol' ) ) );
		$this->assertCount( 1, $items );
		$this->assertSame( 'pxol-activity', $items[0][2] );
		$this->assertSame( 'Origin Lock', $items[0][0] );
		$this->assertEmpty( $submenu['pxol-activity'] ?? array() );

		$menu = array(); // phpcs:ignore WordPress.WP.GlobalVariablesOverride.Prohibited -- Test.
		wp_set_current_user( $editor );
		\Pixelated\OriginLock\Admin\Admin::menu();
		$this->assertEmpty( array_filter( $menu, static fn( $item ) => false !== strpos( (string) $item[2], 'pxol' ) ), 'Editors get no menu' );

		// The dashboard widget.
		wp_set_current_user( $other );
		ob_start();
		\Pixelated\OriginLock\Admin\DashboardWidget::render();
		$html = (string) ob_get_clean();
		$this->assertStringContainsString( 'Blocked by Cloudflare® (24 hours)', $html );
		$this->assertStringContainsString( 'Blocked requests, last 14 days', $html );
		$this->assertStringContainsString( 'Origin Lock is managed by Jane Citizen.', $html );
		$this->assertStringContainsString( 'page=pxol-activity', $html );
		$this->assertStringNotContainsString( 'Open Origin Lock', $html );

		wp_set_current_user( $editor );
		ob_start();
		\Pixelated\OriginLock\Admin\DashboardWidget::render();
		$html = (string) ob_get_clean();
		$this->assertStringNotContainsString( 'is managed by', $html );
		$this->assertStringNotContainsString( 'Blocked requests, last 14 days', $html );
	}

	/**
	 * The parts charts are made of: pies, shares, hours added up, features.
	 */
	public function test_activity_charts() {
		$parts = array(
			array(
				'label' => 'A',
				'class' => 'pxol-s1',
				'value' => 10,
			),
			array(
				'label' => 'B',
				'class' => 'pxol-s3',
				'value' => 5,
			),
			array(
				'label' => 'C',
				'class' => 'pxol-s4',
				'value' => 985,
			),
		);
		ob_start();
		\Pixelated\OriginLock\Admin\ColumnChart::pie( $parts, 'y' );
		$html = (string) ob_get_clean();
		$this->assertStringContainsString( '985 (99%)', $html );
		$this->assertStringContainsString( '10 (1.0%)', $html );
		$this->assertStringContainsString( 'conic-gradient(#257de0 0% 1%,#8b5cf6 1% 1.5%,#c3c4c7 1.5% 100%)', $html );

		$this->assertStringContainsString( '>25%<', \Pixelated\OriginLock\Admin\ColumnChart::share_bar( 1, 4 ) );
		$this->assertStringContainsString( '&lt;1%', \Pixelated\OriginLock\Admin\ColumnChart::share_bar( 1, 400 ) );

		$this->assertSame(
			array(
				array(
					'count'      => 7,
					'dimensions' => array( 'datetimeHour' => 'a' ),
				),
			),
			Activity::sum_hours(
				array(
					array(
						array(
							'count'      => 3,
							'dimensions' => array( 'datetimeHour' => 'a' ),
						),
					),
					array(
						array(
							'count'      => 4,
							'dimensions' => array( 'datetimeHour' => 'a' ),
						),
					),
				)
			)
		);

		$events  = array(
			array( 'source' => 'ratelimit' ) + Activity::event( self::row( '/a' ) ),
			array( 'source' => 'ratelimit' ) + Activity::event( self::row( '/b' ) ),
			array( 'source' => 'firewallcustom' ) + Activity::event( self::row( '/c' ) ),
		);
		$sources = Activity::summary( $events )['sources'];
		$this->assertSame( 'A rate limiting rule', $sources[0]['key'] );
		$this->assertSame( 'One of your custom rules', $sources[1]['key'] );
	}
}
