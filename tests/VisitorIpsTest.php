<?php
/**
 * Visitors' IP addresses, repeats one by one, refreshing and user agents.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock\Tests;

use Pixelated\OriginLock\Abilities;
use Pixelated\OriginLock\Admin\CsvExport;
use Pixelated\OriginLock\Admin\LatestTable;
use Pixelated\OriginLock\Admin\LoginsTable;
use Pixelated\OriginLock\Admin\NotableCard;
use Pixelated\OriginLock\Admin\View;
use Pixelated\OriginLock\Cloudflare\Activity;
use Pixelated\OriginLock\Cloudflare\ApiClient;
use Pixelated\OriginLock\Cloudflare\EventFilter;
use Pixelated\OriginLock\Cloudflare\EventHistory;
use Pixelated\OriginLock\Cloudflare\NotableEvents;
use Pixelated\OriginLock\Cloudflare\UserAgent;
use Pixelated\OriginLock\KeyManager;
use Pixelated\OriginLock\Logger;
use Pixelated\OriginLock\LoginRecord;
use Pixelated\OriginLock\Schema;
use Pixelated\OriginLock\Settings;
use Pixelated\OriginLock\Support\Store;

/**
 * Tests for the visitor_ips setting and what came with it.
 */
class VisitorIpsTest extends TestCase {

	private const IP     = '203.0.113.69';
	private const CHROME = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36';

	/**
	 * Connect without talking to Cloudflare, as someone who manages the plugin.
	 *
	 * @param bool $ips The visitor_ips setting.
	 */
	private function connect( bool $ips = true ): void {
		KeyManager::create_pending();
		KeyManager::promote_pending( 'test' );
		ApiClient::store_token( str_repeat( 'a', 40 ) );
		Settings::update(
			array(
				'key_source'   => Settings::KEY_SOURCE_API,
				'cf_zone_id'   => str_repeat( 'f', 32 ),
				'cf_zone_name' => 'example.org',
				'visitor_ips'  => $ips,
			)
		);
		wp_set_current_user( self::factory()->user->create( array( 'role' => 'administrator' ) ) );
	}

	/**
	 * A row as Cloudflare sends it.
	 *
	 * @param int                  $ago  Seconds ago.
	 * @param array<string, mixed> $over Other values.
	 */
	private static function row( int $ago = 3600, array $over = array() ): array {
		return $over + array(
			'rayName'                     => sprintf( '%016x', 0x0f2a1b3c4d5e0000 + $ago ),
			'datetime'                    => gmdate( 'Y-m-d\TH:i:s\Z', time() - $ago ),
			'action'                      => 'block',
			'source'                      => 'firewallCustom',
			'description'                 => 'Only our country',
			'clientRequestHTTPMethodName' => 'POST',
			'clientRequestPath'           => '/wp-login.php',
			'clientCountryName'           => 'AU',
			'userAgent'                   => self::CHROME,
			'clientASNDescription'        => 'TELSTRA-AS',
			'clientIP'                    => self::IP,
		);
	}

	/**
	 * Answer every GraphQL query with some events, or refuse a field.
	 *
	 * @param array<int, array<string, mixed>> $rows    Rows.
	 * @param string[]                         $refused Fields that make a query fail.
	 */
	private function answer( array $rows, array $refused = array() ): void {
		$this->requests = array();
		$this->mock_http(
			static function ( $url, $args ) use ( $rows, $refused ) {
				foreach ( $refused as $field ) {
					if ( str_contains( (string) $args['body'], $field ) ) {
						return self::response(
							200,
							array(
								'data'   => null,
								'errors' => array( array( 'message' => 'no access to ' . $field ) ),
							)
						);
					}
				}
				$rows = str_contains( (string) $args['body'], 'clientIP' ) ? $rows : array_map( static fn( $row ) => array_diff_key( $row, array( 'clientIP' => '' ) ), $rows );
				return self::response( 200, array( 'data' => array( 'viewer' => array( 'zones' => array( array_fill_keys( array( 'events', 'event' ), $rows ) ) ) ) ) );
			}
		);
	}

	/**
	 * Print something and return it.
	 *
	 * @param callable $output What prints.
	 */
	private static function html( callable $output ): string {
		ob_start();
		$output();
		return (string) ob_get_clean();
	}

	/**
	 * Off, addresses are neither asked for nor kept; on, events already kept gain theirs; off again deletes them.
	 */
	public function test_setting_decides(): void {
		$this->connect( false );
		$this->answer( array( self::row() ) );
		Activity::refresh();
		$this->assertStringNotContainsString( 'clientIP', (string) $this->requests[0]['args']['body'] );
		$this->assertSame( '', Activity::history()[0]['ip'] );

		Settings::update( array( 'visitor_ips' => true ) );
		Activity::refresh();
		$this->assertCount( 1, Activity::history() );
		$this->assertSame( self::IP, Activity::history()[0]['ip'] );
		$this->assertSame( self::IP, Activity::original( Activity::history()[0] )['clientIP'] );

		Settings::update( array( 'visitor_ips' => false ) );
		Activity::forget_ips();
		$this->assertStringNotContainsString( self::IP, (string) wp_json_encode( array( EventHistory::all(), Store::get( Activity::OPTION ) ) ) );
		$this->assertCount( 1, EventHistory::all() );
		$this->assertSame( self::CHROME, EventHistory::all()[0]['agent'] );
	}

	/**
	 * Without addresses the rest is still read, and they are left out for a while.
	 */
	public function test_refused(): void {
		$this->connect();
		$this->answer( array( self::row() ), array( 'clientIP' ) );
		$this->assertSame( '', Activity::refresh()['error'] );
		$this->assertCount( 2, $this->requests );
		$this->assertSame( self::CHROME, Activity::history()[0]['agent'] );
		$this->assertTrue( Activity::ips_refused() );
		Activity::refresh();
		$this->assertCount( 3, $this->requests );

		Activity::forget();
		$this->answer( array( self::row() ), array( 'clientIP', 'userAgent' ) );
		$this->assertSame( '', Activity::refresh()['error'] );
		$this->assertCount( 3, $this->requests );
		$this->assertTrue( Activity::ips_refused() );
		Activity::refresh();
		$this->assertCount( 4, $this->requests, 'Both are remembered.' );
	}

	/**
	 * Only people who manage the plugin see addresses.
	 */
	public function test_managers_only(): void {
		$this->connect();
		$this->answer( array( self::row() ) );
		Activity::refresh();
		$latest = static fn() => self::html( static fn() => LatestTable::section( Activity::stopped_events( Activity::history() ), 1, new EventFilter() ) );
		$ray    = static fn() => self::html( static fn() => View::ray_result( '0f2a1b3c4d5e0e10' ) );
		$this->assertStringContainsString( self::IP, $latest() );
		$this->assertStringContainsString( self::IP, $ray() );
		$this->assertTrue( CsvExport::allowed( 'ips' ) );
		$this->assertContains( self::IP, CsvExport::activity_rows( 'latest', Activity::history(), new EventFilter() )[1] );

		Settings::update( array( 'access_users' => array( get_current_user_id() ) ) );
		wp_set_current_user( self::factory()->user->create( array( 'role' => 'administrator' ) ) );
		$this->assertSame( '', Activity::history()[0]['ip'] );
		$this->assertStringNotContainsString( self::IP, $latest() );
		$this->assertStringNotContainsString( self::IP, $ray() );
		$this->assertStringNotContainsString( 'pxol_refresh_activity', $latest() );
		$this->assertFalse( CsvExport::allowed( 'ips' ) );
		$this->assertStringNotContainsString( self::IP, (string) wp_json_encode( array( CsvExport::activity_rows( 'latest', Activity::history(), new EventFilter() ), NotableEvents::all() ) ) );
	}

	/**
	 * A row of repeats opens as its single requests, which the CSV follows.
	 */
	public function test_repeats_one_by_one(): void {
		$this->connect();
		$other = self::row( 70, array( 'clientIP' => '198.51.100.4' ) );
		$this->answer( array( self::row( 60 ), $other, self::row( 90 ), self::row( 130 ), self::row( 9000 ) ) );
		Activity::refresh();
		$stopped = Activity::stopped_events( Activity::history() );
		$groups  = Activity::repeats( $stopped );
		$this->assertSame( array( 3, 1, 1 ), array_column( $groups, 'count' ), 'Another address is another row.' );
		$filter = new EventFilter( array( 'repeats' => $groups[0]['group'] ) );
		$this->assertSame( $groups[0]['rays'], array_column( $filter->narrow( $stopped ), 'ray' ) );
		$this->assertStringContainsString( rawurlencode( $groups[0]['group'] ), self::html( static fn() => LatestTable::section( $stopped, 1, new EventFilter() ) ) );

		$html = self::html( static fn() => LatestTable::section( $stopped, 1, $filter ) );
		$this->assertSame( 3, substr_count( $html, '<tr role="row" data-time' ) );
		$this->assertStringContainsString( 'Repeats of: <strong>POST /wp-login.php', $html );
		$this->assertCount( 4, CsvExport::activity_rows( 'latest', Activity::history(), $filter ) );

		// The name stays the same when the attack goes on.
		$more = array_merge( array( array( 'time' => time() ) + $stopped[0] ), $stopped );
		$this->assertCount( 4, $filter->narrow( $more ) );
		$this->assertSame( array(), ( new EventFilter( array( 'repeats' => 'x' ) ) )->fields );
		$gone = new EventFilter( array( 'repeats' => '0000000000000001-000000000000' ) );
		$this->assertStringContainsString( 'no longer kept', self::html( static fn() => LatestTable::section( $stopped, 1, $gone ) ) );
	}

	/**
	 * Filters and top lists by address and browser.
	 */
	public function test_filter_and_lists(): void {
		$this->connect();
		$event = Activity::event( self::row() );
		$this->assertTrue( ( new EventFilter( array( 'ip' => self::IP ) ) )->matches( $event ) );
		$this->assertFalse( ( new EventFilter( array( 'ip' => '203.0.113.6' ) ) )->matches( $event ) );
		$this->assertTrue( ( new EventFilter( array( 'agent' => 'Chrome 143 on Windows' ) ) )->matches( $event ) );
		$summary = Activity::summary( array( $event, array( 'action' => 'managed_challenge' ) + $event ) );
		$this->assertSame(
			array(
				array(
					'key'        => self::IP,
					'weight'     => 2,
					'challenged' => 1,
				),
			),
			$summary['ips']
		);
		$this->assertSame( 'Chrome 143 on Windows', $summary['agents'][0]['key'] );
		$this->assertSame( '', Activity::event( self::row( 1, array( 'clientIP' => '<b>' ) ) )['ip'] );
	}

	/**
	 * One refresh a minute, unless the token was refused.
	 */
	public function test_refresh_wait(): void {
		$this->connect();
		$this->assertSame( 0, Activity::refresh_wait() );
		$this->answer( array() );
		Activity::refresh();
		$this->assertGreaterThan( 50, Activity::refresh_wait() );
		$last = Store::get( Activity::OPTION );
		Store::set( Activity::OPTION, array( 'error' => 'no_permission' ) + $last );
		$this->assertSame( 0, Activity::refresh_wait() );
		Store::set( Activity::OPTION, array( 'time' => time() - 60 ) + $last );
		$this->assertSame( 0, Activity::refresh_wait() );
	}

	/**
	 * User agents in a few words.
	 */
	public function test_user_agents(): void {
		foreach ( array(
			''                              => '',
			self::CHROME                    => 'Chrome 143 on Windows',
			self::CHROME . ' Edg/143.0.0.0' => 'Edge 143 on Windows',
			'Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1' => 'Safari 18 on iOS',
			'Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0' => 'Firefox 133 on Linux',
			'Mozilla/5.0 (Windows NT 6.1; Trident/7.0; rv:11.0) like Gecko' => 'Internet Explorer 11 on Windows',
			'Mozilla/5.0 (compatible; AhrefsBot/7.0; +http://ahrefs.com/robot/)' => 'AhrefsBot',
			'python-requests/2.31'          => 'python-requests',
			'Jetpack by WordPress.com'      => 'Jetpack by WordPress.com',
			'/etc'                          => '/etc',
			'Mozilla/5.0'                   => 'Mozilla/5.0',
			str_repeat( 'x', 90 )           => str_repeat( 'x', 39 ) . '…',
		) as $agent => $label ) {
			$this->assertSame( $label, UserAgent::label( (string) $agent ), (string) $agent );
		}
	}

	/**
	 * Logins keep the address Cloudflare gives, only on requests proven to come from it.
	 */
	public function test_login_addresses(): void {
		$header = array( 'HTTP_CF_CONNECTING_IP' => self::IP );
		$this->assertSame( self::IP, LoginRecord::ip( $header + array( 'REMOTE_ADDR' => '173.245.48.5' ) ) );
		$this->assertSame( '198.51.100.9', LoginRecord::ip( $header + array( 'REMOTE_ADDR' => '198.51.100.9' ) ) );
		$this->assertSame( '', LoginRecord::ip( $header + array( 'REMOTE_ADDR' => '127.0.0.1' ) ) );

		$id = self::factory()->user->create( array( 'role' => 'editor' ) );
		LoginRecord::add( $id, true, 'AU', null, self::IP );
		$this->assertSame( '', LoginRecord::rows()[0]['ip'], 'Off by default.' );
		Settings::update( array( 'visitor_ips' => true ) );
		LoginRecord::add( $id, true, 'AU', null, self::IP );
		LoginRecord::add( $id, true, 'AU', null, '2001:db8::1' );
		$this->assertCount( 3, LoginRecord::rows() );
		wp_set_current_user( self::factory()->user->create( array( 'role' => 'administrator' ) ) );
		$this->assertStringContainsString( '2001:db8::1', self::html( array( LoginsTable::class, 'render' ) ) );
		$this->assertContains( self::IP, array_merge( ...LoginsTable::csv() ) );

		LoginRecord::forget_ips();
		$rows = LoginRecord::rows();
		$this->assertSame( array( array( '', 3 ) ), array_map( static fn( $row ) => array( $row['ip'], $row['times'] ), $rows ) );

		// Password guessing from many addresses cannot fill the table.
		for ( $i = 0; $i < 80; $i++ ) {
			LoginRecord::add( $id, false, 'CN', 1000 * MINUTE_IN_SECONDS + time(), '10.0.0.' . $i );
		}
		$this->assertCount( 61, LoginRecord::rows( 0, 500, false ) );
	}

	/**
	 * Addresses go even when their logins cannot be kept, and the log says so.
	 */
	public function test_forgetting_survives_a_failure(): void {
		Settings::update( array( 'visitor_ips' => true ) );
		LoginRecord::add( self::factory()->user->create(), true, 'AU', null, self::IP );
		$break = static fn( $sql ) => str_contains( $sql, 'INSERT INTO ' . LoginRecord::table() ) ? 'INSERT INTO nowhere VALUES (1)' : $sql;
		add_filter( 'query', $break );
		LoginRecord::forget_ips();
		remove_filter( 'query', $break );
		$this->assertSame( array(), LoginRecord::rows() );
		$this->assertStringContainsString( 'could not be kept', (string) wp_json_encode( Logger::query( array() ) ) );
	}

	/**
	 * The table of 0.9.6 gains the address and keeps its rows.
	 */
	public function test_upgrade(): void {
		global $wpdb;
		$table = LoginRecord::table();
		// phpcs:disable WordPress.DB, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- The plugin's own table.
		$wpdb->query( "DROP TABLE {$table}" );
		$wpdb->query( "CREATE TABLE {$table} (minute int(10) unsigned NOT NULL, user_id bigint(20) unsigned NOT NULL, success tinyint(1) unsigned NOT NULL, country char(2) NOT NULL DEFAULT '', times int(10) unsigned NOT NULL DEFAULT 1, PRIMARY KEY  (minute, user_id, success, country), KEY user_id (user_id))" );
		$wpdb->query( $wpdb->prepare( "INSERT INTO {$table} VALUES (%d, 1, 1, 'AU', 2)", intdiv( time(), 60 ) ) );
		Store::set( 'pxol_db_version', 3 );
		Schema::maybe_upgrade();
		$this->assertSame( '', $wpdb->last_error );
		$this->assertCount( 5, $wpdb->get_results( "SHOW KEYS FROM {$table} WHERE Key_name = 'PRIMARY'" ) );
		// phpcs:enable
		$this->assertSame( 2, LoginRecord::rows()[0]['times'] );
		$this->assertSame( Schema::VERSION, (int) Store::get( 'pxol_db_version' ) );
	}

	/**
	 * An address an account signed in from is the strongest sign of a person.
	 */
	public function test_notable_uses_addresses(): void {
		$this->connect();
		$id = self::factory()->user->create( array( 'user_login' => 'jane' ) );
		LoginRecord::add( $id, true, 'NZ', time() - 3 * DAY_IN_SECONDS, self::IP );
		$scan = array( 'clientASNDescription' => 'AMAZON-02' );
		$this->answer( array( self::row( 3600, $scan ), self::row( 7200, $scan + array( 'clientIP' => '198.51.100.4', 'clientCountryName' => 'CN' ) ) ) ); // phpcs:ignore WordPress.Arrays.ArrayDeclarationSpacing.AssociativeArrayFound -- Short list.
		Activity::refresh();
		$events = NotableEvents::all();
		$this->assertCount( 1, $events );
		$this->assertSame( NotableEvents::PROBABLY, $events[0]['verdict'] );
		$this->assertSame( array( self::IP ), $events[0]['ips'] );
		$this->assertNull( $events[0]['accounts'][0]['minutes'] );
		$html = self::html( static fn() => NotableCard::render() );
		$this->assertStringContainsString( 'jane signed in from the same IP address', $html );
		$this->assertStringContainsString( self::IP . '</a>', $html );
		$this->assertSame( array( self::IP ), Abilities::notable()['events'][0]['ips'] );
	}

	/**
	 * "Hide this one" lasts until it happens again; "and ones like it" for good.
	 */
	public function test_hide_one(): void {
		$this->connect();
		LoginRecord::add( get_current_user_id(), true, 'AU', null, self::IP );
		$this->answer( array( self::row( 7200 ) ) );
		Activity::refresh();
		$item = NotableEvents::all()[0];
		NotableEvents::set_hidden( $item['id'], true, $item['last'] );
		$this->assertTrue( NotableEvents::all()[0]['hidden'] );
		$this->answer( array( self::row( 60 ), self::row( 7200 ) ) );
		Activity::refresh();
		$this->assertFalse( NotableEvents::all()[0]['hidden'], 'It happened again.' );
		NotableEvents::set_hidden( $item['id'], true );
		$this->assertSame( array( $item['id'] ), NotableEvents::hidden_ids() );
		$this->assertTrue( NotableEvents::all()[0]['hidden'] );
		NotableEvents::set_hidden( $item['id'], false );
		$this->assertSame( array(), NotableEvents::hidden_ids() );
	}
}
