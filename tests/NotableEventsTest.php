<?php
/**
 * Kept Cloudflare events, the login record, live rules and notable events.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock\Tests;

use Pixelated\OriginLock\Abilities;
use Pixelated\OriginLock\Admin\CsvExport;
use Pixelated\OriginLock\Admin\NotableCard;
use Pixelated\OriginLock\Cloudflare\Activity;
use Pixelated\OriginLock\Cloudflare\ApiClient;
use Pixelated\OriginLock\Cloudflare\EventHistory;
use Pixelated\OriginLock\Cloudflare\LiveRule;
use Pixelated\OriginLock\Cloudflare\NotableEvents;
use Pixelated\OriginLock\KeyManager;
use Pixelated\OriginLock\LoginRecord;
use Pixelated\OriginLock\Settings;
use Pixelated\OriginLock\Support\Store;

/**
 * Tests for EventHistory, LoginRecord, LiveRule and NotableEvents.
 */
class NotableEventsTest extends TestCase {

	private const ZONE   = 'ffffffffffffffffffffffffffffffff';
	private const RULE   = 'abcdef0123456789abcdef0123456789';
	private const CHROME = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36';

	/**
	 * Connect without talking to Cloudflare, with a snapshot of some events.
	 *
	 * @param array<int, array<string, mixed>> $events Stored events.
	 */
	private function connect( array $events = array() ): void {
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
		Store::set(
			Activity::OPTION,
			array(
				'zone_id' => self::ZONE,
				'zone'    => 'example.org',
				'time'    => time(),
				'fetched' => time(),
				'error'   => '',
				'events'  => $events,
			)
		);
	}

	/**
	 * A stored event: a person at the login page, stopped by a custom rule.
	 *
	 * @param array<string, mixed> $over Other values.
	 */
	private static function event( array $over = array() ): array {
		static $n = 0;
		return $over + array(
			'ray'     => sprintf( '%016x', 0x0f2a1b3c4d5e0000 + ( ++$n ) ),
			'time'    => time() - HOUR_IN_SECONDS,
			'action'  => 'block',
			'source'  => 'firewallCustom',
			'rule'    => 'Only our country',
			'method'  => 'GET',
			'path'    => '/wp-login.php',
			'country' => 'AU',
			'weight'  => 1,
			'rule_id' => self::RULE,
			'status'  => 403,
			'network' => 'TELSTRA-AS Telstra Limited',
			'agent'   => self::CHROME,
		);
	}

	/**
	 * Events add up across refreshes without doubles, and old or surplus ones go.
	 */
	public function test_history_adds_up(): void {
		$this->connect();
		$old   = self::event( array( 'time' => time() - 20 * DAY_IN_SECONDS ) );
		$new   = self::event();
		$again = self::event(
			array(
				'ray'    => $new['ray'],
				'source' => 'bic',
			)
		);
		EventHistory::add( array( $old ) );
		EventHistory::add( array( $new, $again ) );
		EventHistory::add( array( $new ) );
		$this->assertCount( 3, Activity::history() );
		$this->assertEquals( $old, Activity::history()[2] );

		Settings::update( array( 'activity_days' => 14 ) );
		$this->assertCount( 2, Activity::history() );
		EventHistory::prune();
		Settings::update( array( 'activity_days' => 30 ) );
		$this->assertCount( 2, Activity::history(), 'Deleted, not just left out.' );

		$many = array();
		for ( $i = 0; $i < EventHistory::LIMIT + 20; $i++ ) {
			$many[] = self::event( array( 'time' => time() - $i ) );
		}
		EventHistory::add( $many );
		$kept = Activity::history();
		$this->assertCount( EventHistory::LIMIT, $kept );
		$this->assertSame( $many[0]['ray'], $kept[0]['ray'] );

		Settings::update( array( 'cf_zone_id' => str_repeat( 'e', 32 ) ) );
		$this->assertSame( array(), Activity::history(), 'Another domain sees none of it.' );
		ApiClient::forget_token();
		$this->assertSame( array(), EventHistory::all() );
	}

	/**
	 * Logins are recorded for accounts only, folded by minute, and purged.
	 */
	public function test_login_record(): void {
		$id   = self::factory()->user->create(
			array(
				'role'       => 'administrator',
				'user_login' => 'jane',
				'user_email' => 'jane@example.org',
			)
		);
		$user = get_userdata( $id );
		do_action( 'wp_login', 'jane', $user );
		do_action( 'wp_login_failed', 'jane@example.org' );
		do_action( 'wp_login_failed', 'jane' );
		do_action( 'wp_login_failed', 'not-an-account' );
		$rows = LoginRecord::rows();
		$this->assertCount( 2, $rows );
		$this->assertTrue( $rows[0]['success'] );
		$this->assertSame( 2, $rows[1]['times'] );
		$this->assertSame( '', $rows[0]['country'] );

		LoginRecord::add( $id, true, 'NZ', time() - 40 * DAY_IN_SECONDS );
		LoginRecord::add( $id, true, 'AU', time() - DAY_IN_SECONDS );
		$this->assertSame( array( 'AU' ), LoginRecord::staff_countries() );
		LoginRecord::purge();
		Settings::update( array( 'login_days' => 60 ) );
		$this->assertSame( array( 'AU' ), LoginRecord::staff_countries() );

		$reader = self::factory()->user->create( array( 'role' => 'subscriber' ) );
		LoginRecord::add( $reader, true, 'FR' );
		$this->assertSame( array( 'AU' ), LoginRecord::staff_countries(), 'Subscribers do not run the site.' );
		do_action( 'deleted_user', $id );
		$this->assertCount( 1, LoginRecord::rows() );

		Settings::update( array( 'log_logins' => false ) );
		LoginRecord::add( $reader, false, 'FR' );
		$this->assertCount( 1, LoginRecord::rows() );
	}

	/**
	 * The country header counts only on requests that came from Cloudflare.
	 */
	public function test_login_country_needs_proof(): void {
		$header = array( 'HTTP_CF_IPCOUNTRY' => 'au' );
		$this->assertSame( 'AU', LoginRecord::country( $header + array( 'REMOTE_ADDR' => '173.245.48.5' ) ) );
		$this->assertSame( '', LoginRecord::country( $header + array( 'REMOTE_ADDR' => '203.0.113.9' ) ) );
		$this->assertSame(
			'',
			LoginRecord::country(
				array(
					'REMOTE_ADDR'       => '173.245.48.5',
					'HTTP_CF_IPCOUNTRY' => '<b>',
				)
			)
		);
	}

	/**
	 * Common rules read as a sentence; anything else is left alone.
	 */
	public function test_rule_words(): void {
		$words = array(
			'(http.request.uri.path eq "/wp-login.php" and ip.src.country ne "AU")' => 'This rule blocks requests when the path is /wp-login.php, and the country is not Australia.',
			'(http.request.uri.path contains "/xmlrpc.php") and (ip.geoip.country in {"CN" "RU"})' => 'This rule blocks requests when the path contains /xmlrpc.php, and the country is China or Russia.',
			'starts_with(http.request.uri.path, "/wp-admin/")' => 'This rule blocks requests when the path starts with /wp-admin/.',
			'(not ip.src.country in {"AU" "NZ"})' => 'This rule blocks requests when the country is not Australia or New Zealand.',
			'(http.request.uri.path eq "/a") or (http.request.uri.path eq "/b")' => '',
			'http.request.uri.path eq "/a" and not (ip.src.country eq "AU" and ip.src.country eq "NZ")' => '',
			'http.request.uri.path eq "/a" and ip.src ne 203.0.113.1' => '',
			'http.request.uri.path eq "/a" and'   => '',
			'ip.src.country eq "AU" xor ip.src.country eq "NZ"' => '',
			'true'                                => '',
			''                                    => '',
		);
		foreach ( $words as $expression => $text ) {
			$this->assertSame( $text, LiveRule::words( $expression ), $expression );
		}
		$this->assertSame(
			'This rule shows a challenge when one visitor sends more than 5 requests in 10 seconds, and the path is /wp-login.php. It goes on doing so for 1 minute.',
			LiveRule::words(
				'http.request.uri.path eq "/wp-login.php"',
				'managed_challenge',
				array(
					'requests_per_period' => 5,
					'period'              => 10,
					'mitigation_timeout'  => 60,
				)
			)
		);
	}

	/**
	 * A rule is read live, shown to managers, and never stored.
	 */
	public function test_rule_is_shown_and_not_stored(): void {
		$this->connect();
		$secret = '(http.request.uri.path eq "/secret-door" and ip.src ne 198.51.100.77)';
		$this->mock_http(
			static fn( $url ) => str_contains( $url, 'http_request_firewall_custom/entrypoint' ) ? self::cf_ok(
				array(
					'rules' => array(
						array(
							'id'          => self::RULE,
							'description' => 'Only us',
							'action'      => 'block',
							'expression'  => $secret,
							'enabled'     => true,
						),
					),
				)
			) : self::cf_error( 403, 10000, 'Authentication error' )
		);
		ob_start();
		NotableCard::rule( self::event() );
		$html = (string) ob_get_clean();
		$this->assertStringContainsString( esc_html( $secret ), $html );
		$this->assertStringContainsString( 'Origin Lock does not store it', $html );

		global $wpdb;
		foreach ( array(
			$wpdb->options             => 'option_value',
			$wpdb->prefix . 'pxol_log' => 'context',
			EventHistory::table()      => 'data',
		) as $table => $column ) {
			$this->assertSame( '0', $wpdb->get_var( "SELECT COUNT(*) FROM {$table} WHERE {$column} LIKE '%secret-door%'" ), $table ); // phpcs:ignore WordPress.DB
			$this->assertSame( '', $wpdb->last_error );
		}

		$this->assertSame( 'no_permission', LiveRule::read( 'rateLimit', self::RULE )['error'] );
		$this->assertSame( 'absent', LiveRule::read( 'firewallCustom', str_repeat( '1', 32 ) )['error'] );
		$this->assertFalse( LiveRule::readable( 'firewallManaged', self::RULE ) );
		$this->assertFalse( LiveRule::readable( 'firewallCustom', '../x' ) );
	}

	/**
	 * Which events stand out.
	 */
	public function test_what_is_notable(): void {
		$editor = self::factory()->user->create( array( 'role' => 'editor' ) );
		LoginRecord::add( $editor, true, 'AU', time() - 55 * MINUTE_IN_SECONDS );
		$verdict = static function ( array ...$events ): string {
			$all = NotableEvents::all( $events );
			return $all ? $all[0]['verdict'] : '';
		};
		$this->assertSame( 'probably', $verdict( self::event() ) );
		$this->assertSame( '', $verdict( self::event( array( 'time' => time() - 8 * DAY_IN_SECONDS ) ) ), 'Too old.' );
		$this->assertSame( '', $verdict( self::event( array( 'country' => 'CN' ) ) ) );
		$this->assertSame( '', $verdict( self::event( array( 'agent' => 'python-requests/2.31' ) ) ) );
		$this->assertSame( '', $verdict( self::event( array( 'agent' => '' ) ) ), 'Nothing to go by.' );
		$this->assertSame( '', $verdict( self::event( array( 'path' => '/.env' ) ) ) );
		$this->assertSame( '', $verdict( self::event( array( 'action' => 'log' ) ) ) );
		$this->assertSame( 'maybe', $verdict( self::event( array( 'network' => 'AMAZON-02' ) ) ) );
		$this->assertSame( 'maybe', $verdict( self::event( array( 'weight' => 100 ) ) ), 'A sampled event stands for many.' );
		$this->assertSame(
			'service',
			$verdict(
				self::event(
					array(
						'agent' => 'Jetpack by WordPress.com',
						'path'  => '/xmlrpc.php',
					)
				)
			)
		);

		$challenge = self::event(
			array(
				'action'  => 'managed_challenge',
				'country' => 'FR',
				'path'    => '/contact/',
			)
		);
		$passed    = array(
			'action' => 'managed_challenge_interactive_solved',
			'time'   => $challenge['time'] + 20,
		) + $challenge;
		$this->assertSame( '', $verdict( $challenge ) );
		$this->assertSame( 'probably', $verdict( $passed, $challenge ) );

		$item = NotableEvents::all( array( self::event(), self::event() ) );
		$this->assertCount( 1, $item );
		$this->assertSame( 2, $item[0]['count'] );
		$this->assertSame( $editor, $item[0]['accounts'][0]['user_id'] );
	}

	/**
	 * Browsers and what pretends to be one.
	 */
	public function test_browser(): void {
		$this->assertTrue( NotableEvents::browser( self::CHROME ) );
		$this->assertTrue( NotableEvents::browser( 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1' ) );
		$this->assertTrue( NotableEvents::browser( 'Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0' ) );
		$this->assertFalse( NotableEvents::browser( str_replace( '143', '78', self::CHROME ) ) );
		$this->assertFalse( NotableEvents::browser( 'Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)' ) );
		$this->assertFalse( NotableEvents::browser( 'Mozilla/5.0' ) );
		$this->assertNull( NotableEvents::browser( '' ) );
	}

	/**
	 * Hiding covers later events like it; the card and ability leave it out.
	 */
	public function test_hide_and_card(): void {
		wp_set_current_user( self::factory()->user->create( array( 'role' => 'administrator' ) ) );
		LoginRecord::add( get_current_user_id(), true, 'AU' );
		$this->connect( array( self::event( array( 'rule' => '<script>x</script>' ) ) ) );
		$render = static function (): string {
			ob_start();
			NotableCard::render();
			return (string) ob_get_clean();
		};
		$html   = $render();
		$this->assertStringContainsString( 'Probably a person', $html );
		$this->assertStringContainsString( 'pxol-live-rule', $html );
		$this->assertStringNotContainsString( '<script>', $html );
		$this->assertCount( 1, Abilities::notable()['events'] );

		NotableEvents::set_hidden( NotableEvents::all()[0]['id'], true );
		NotableEvents::set_hidden( '../bad', true );
		$this->assertCount( 1, NotableEvents::hidden_ids() );
		$this->connect( array( self::event( array( 'rule' => '<script>x</script>' ) ) ) );
		$this->assertStringContainsString( 'Hidden events (1)', $render() );
		$this->assertSame( array(), Abilities::notable()['events'] );

		// Other administrators see neither the rule nor accounts, and cannot hide.
		$viewer = self::factory()->user->create( array( 'role' => 'administrator' ) );
		Settings::update( array( 'access_users' => array( get_current_user_id() ) ) );
		NotableEvents::set_hidden( NotableEvents::all()[0]['id'], false );
		wp_set_current_user( $viewer );
		$html = $render();
		$this->assertStringContainsString( 'Probably a person', $html );
		$this->assertStringNotContainsString( 'pxol-live-rule', $html );
		$this->assertStringNotContainsString( 'pxol_event_visibility', $html );
		$this->assertStringNotContainsString( 'so it may have been them', $html );
		$this->assertFalse( CsvExport::allowed( 'logins' ) );
	}
}
