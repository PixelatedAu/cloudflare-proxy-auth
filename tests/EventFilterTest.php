<?php
/**
 * Filters and CSV downloads on Cloudflare activity.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock\Tests;

use Pixelated\OriginLock\Admin\ActivityCharts;
use Pixelated\OriginLock\Admin\CsvExport;
use Pixelated\OriginLock\Admin\LatestTable;
use Pixelated\OriginLock\Admin\View;
use Pixelated\OriginLock\Cloudflare\Activity;
use Pixelated\OriginLock\Cloudflare\EventFilter;
use Pixelated\OriginLock\Logger;
use Pixelated\OriginLock\Settings;

/**
 * Filter and CSV tests.
 */
class EventFilterTest extends TestCase {

	/**
	 * A path as an attacker sends it; sanitize_text_field() would change it.
	 */
	private const ATTACK = '/index.php/%27%20UNION%20<b>&x=1+2';

	/**
	 * A stored event.
	 *
	 * @param array<string, mixed> $change Fields to change.
	 * @return array<string, mixed>
	 */
	private static function event( array $change = array() ): array {
		return $change + array(
			'ray'     => 'a6d1378200000001',
			'time'    => time() - 60,
			'action'  => 'block',
			'source'  => 'firewallManaged',
			'rule'    => 'SQLi',
			'method'  => 'GET',
			'path'    => '/',
			'country' => 'US',
			'weight'  => 1,
		);
	}

	/**
	 * Every field narrows; unknown fields and values are ignored.
	 */
	public function test_matches(): void {
		$event = self::event( array( 'path' => self::ATTACK ) );
		foreach ( array(
			array( 'country' => 'US' ),
			array( 'action' => 'blocked' ),
			array( 'feature' => 'firewallmanaged' ),
			array( 'rule' => 'SQLi' ),
			array( 'path' => self::ATTACK ),
			array( 'kind' => 'attacks' ),
			array( 'request' => 'get /INDEX' ),
			array( 'when' => '3600' ),
			array( 'when' => EventFilter::hour( $event['time'] ) ),
			array( 'when' => substr( EventFilter::hour( $event['time'] ), 0, 10 ) ),
			array( 'when' => '5', 'other' => 'x', 'country' => array( 'US' ) ), // phpcs:ignore WordPress.Arrays.ArrayDeclarationSpacing.AssociativeArrayFound -- Short list.
		) as $fields ) {
			$this->assertTrue( ( new EventFilter( $fields ) )->matches( $event ), (string) wp_json_encode( $fields ) );
		}
		foreach ( array(
			'country' => 'AU',
			'action'  => 'challenged',
			'feature' => 'bic',
			'rule'    => 'SQL',
			'path'    => '/index.php/',
			'kind'    => 'probes',
			'request' => 'wp-login',
			'when'    => '2020-01-01 10',
		) as $name => $value ) {
			$this->assertFalse( ( new EventFilter( array( $name => $value ) ) )->matches( $event ), $name );
		}
		$this->assertFalse( ( new EventFilter( array( 'when' => '3600' ) ) )->matches( self::event( array( 'time' => time() - 4000 ) ) ) );
		$this->assertSame( array(), ( new EventFilter( 'nonsense' ) )->fields );
	}

	/**
	 * A link's address leads back to the same filter, whatever a path holds.
	 */
	public function test_link_round_trip(): void {
		$filter = new EventFilter( array( 'path' => self::ATTACK ) );
		$url    = LatestTable::url( $filter, 3 );
		$this->assertStringEndsWith( '#pxol-latest', $url );
		parse_str( (string) wp_parse_url( $url, PHP_URL_QUERY ), $query );
		$this->assertSame( '3', $query['latest'] );
		$_GET = wp_slash( $query );
		$this->assertSame( array( 'path' => self::ATTACK ), EventFilter::from_query()->fields );
		$_GET = array();
	}

	/**
	 * Without JavaScript the server filters and pages the rows itself.
	 */
	public function test_table_is_filtered(): void {
		$rows = array();
		for ( $i = 0; $i < 60; $i++ ) {
			$rows[] = self::event(
				array(
					'path'    => '/p' . $i,
					'country' => $i % 2 ? 'US' : 'AU',
				)
			);
		}
		ob_start();
		LatestTable::render( Activity::repeats( $rows ), 2, new EventFilter( array( 'country' => 'AU' ) ) );
		$html = (string) ob_get_clean();
		$this->assertSame( 60, substr_count( $html, '<tr role="row" data-time' ) );
		$this->assertSame( 5, preg_match_all( '/<tr role="row" data-time[^>]*(class="alternate"|"US")?>/', (string) preg_replace( '/<tr role="row" data-time[^>]* hidden>/', '', $html ) ) );
		$this->assertStringContainsString( '26–30 of 30', $html );
		$this->assertStringContainsString( 'pxol_filter%5Bcountry%5D=AU', $html );
		$this->assertStringContainsString( 'data-pxol-remove="country"', $html, 'A chip that removes the filter' );
		$this->assertMatchesRegularExpression( '/data-pxol-clear href="[^"?]*\?page=[a-z-]+(&#038;|&amp;)tab=activity#pxol-latest"/', $html, 'Clear all works without JavaScript' );
		$this->assertMatchesRegularExpression( '/name="pxol_filter\[country\]"[^>]*value="AU"/', $html, 'The CSV follows the filter' );
		$this->assertMatchesRegularExpression( '/<option value="country:AU" *selected/', $html );
	}

	/**
	 * Lists split blocked from challenged, and rows carry the feature's own code.
	 */
	public function test_summary_split(): void {
		$summary = Activity::summary(
			array(
				self::event( array( 'weight' => 3 ) ),
				self::event( array( 'action' => 'managed_challenge' ) ),
				self::event( array( 'source' => 'botFight', 'rule' => '', 'action' => 'managed_challenge' ) ), // phpcs:ignore WordPress.Arrays.ArrayDeclarationSpacing.AssociativeArrayFound -- Short list.
				self::event( array( 'source' => 'hot' ) ),
				self::event( array( 'source' => 'validation' ) ),
			)
		);
		$this->assertSame( 'firewallmanaged', $summary['sources'][0]['source'] );
		$this->assertSame( array( 4, 1 ), array( $summary['sources'][0]['weight'], $summary['sources'][0]['challenged'] ) );
		$this->assertSame( array( 7, 2 ), array( $summary['countries'][0]['weight'], $summary['countries'][0]['challenged'] ) );
		$parts = ActivityCharts::feature_parts( $summary['sources'] );
		$this->assertSame( array( 'pxol-s1', 'pxol-s3', 'pxol-s4' ), array_column( $parts, 'class' ) );
		$this->assertSame( array( 4, 1, 2 ), array_column( $parts, 'value' ) );
	}

	/**
	 * The CSV has every event that matches, and text from outside cannot run as a formula.
	 */
	public function test_activity_csv(): void {
		$events = array(
			self::event( array( 'rule' => '=HYPERLINK("https://example.com")' ) ),
			self::event( array( 'ray' => 'a6d1378200000002' ) ),
			self::event(
				array(
					'country' => 'AU',
					'agent'   => 'curl/8',
				)
			),
			self::event( array( 'action' => 'log' ) ),
		);
		$rows   = CsvExport::activity_rows( 'latest', $events, new EventFilter( array( 'country' => 'US' ) ) );
		$this->assertCount( 3, $rows, 'A header, and repeats are not folded.' );
		$this->assertCount( 11, $rows[0] );
		foreach ( CsvExport::ACTIVITY_TABLES as $table ) {
			$rows = CsvExport::activity_rows( $table, $events, new EventFilter() );
			$this->assertGreaterThan( 1, count( $rows ), $table );
			$this->assertCount( 1, array_unique( array_map( 'count', $rows ) ), $table );
		}

		$out = fopen( 'php://memory', 'w+' );
		CsvExport::write( $out, array( array( '=1+1', '@x', "\t=1", '-2', -2, 'a "b", c' ) ) );
		rewind( $out );
		$this->assertSame( "\xEF\xBB\xBF'=1+1,'@x,\"'\t=1\",'-2,-2,\"a \"\"b\"\", c\"\n", stream_get_contents( $out ) );
	}

	/**
	 * Lists hold more than the ten rows the page shows.
	 */
	public function test_lists_are_complete(): void {
		$events = array();
		for ( $i = 0; $i < 30; $i++ ) {
			$events[] = self::event( array( 'path' => '/p' . $i ) );
		}
		$this->assertCount( 10, Activity::summary( $events )['paths'] );
		$this->assertCount( 31, CsvExport::activity_rows( 'paths', $events, new EventFilter() ) );
	}

	/**
	 * The logs download follows the filters and goes past one batch.
	 */
	public function test_logs_csv(): void {
		Settings::update( array( 'log_level' => 'debug' ) );
		for ( $i = 0; $i < 205; $i++ ) {
			Logger::log( Logger::INFO, Logger::CH_SETUP, 'Findme ' . $i );
		}
		Logger::log( Logger::INFO, Logger::CH_SETUP, 'Something else' );
		$rows = iterator_to_array( CsvExport::log_rows( array( 'search' => 'Findme' ) ), false );
		$this->assertCount( 206, $rows );
		$this->assertCount( 205, array_unique( array_column( array_slice( $rows, 1 ), 0 ) ) );
	}

	/**
	 * Read-only administrators can download what they can see, but not the logs.
	 */
	public function test_who_may_download(): void {
		wp_set_current_user( self::factory()->user->create( array( 'role' => 'administrator' ) ) );
		$this->assertTrue( CsvExport::allowed( 'latest' ) );
		$this->assertTrue( CsvExport::allowed( 'logs' ) );
		$this->assertFalse( CsvExport::allowed( 'settings' ) );
		$other = self::factory()->user->create( array( 'role' => 'administrator' ) );
		Settings::update( array( 'access_users' => array( $other ) ) );
		$this->assertTrue( CsvExport::allowed( 'latest' ) );
		$this->assertFalse( CsvExport::allowed( 'logs' ) );
		wp_set_current_user( self::factory()->user->create( array( 'role' => 'editor' ) ) );
		$this->assertFalse( CsvExport::allowed( 'latest' ) );
	}

	/**
	 * Hours follow the site's time zone, also one half an hour off UTC.
	 */
	public function test_when_in_the_sites_time_zone(): void {
		update_option( 'timezone_string', 'Australia/Darwin' ); // UTC+9:30.
		$time = (int) strtotime( '2026-12-24T04:45:00Z' );
		$this->assertSame( '2026-12-24 13', EventFilter::hour( $time ), 'The hour from 13:30' );
		$this->assertStringEndsWith( ', 13:30–14:30', EventFilter::when_label( '2026-12-24 13' ) );
		$event = self::event( array( 'time' => $time ) );
		$this->assertTrue( ( new EventFilter( array( 'when' => '2026-12-24' ) ) )->matches( $event ) );
		$this->assertFalse( ( new EventFilter( array( 'when' => '2026-12-24 14' ) ) )->matches( $event ) );
	}

	/**
	 * The heat map counts what was stopped and what bypassed Cloudflare®, by
	 * the site's days and hours, and tells unknown from none.
	 */
	public function test_heat_map(): void {
		update_option( 'timezone_string', 'Australia/Darwin' );
		$now  = (int) strtotime( '2026-12-24T04:45:00Z' );
		$hour = $now - $now % HOUR_IN_SECONDS;
		$heat = ActivityCharts::heat(
			array(
				'hours'           => array( $hour => 5, $hour - DAY_IN_SECONDS => 40 ), // phpcs:ignore WordPress.Arrays.ArrayDeclarationSpacing.AssociativeArrayFound -- Short list.
				'since'           => $hour - 2 * DAY_IN_SECONDS,
				'challenge_hours' => array( $hour => 2 ),
				'challenge_since' => $hour - 2 * DAY_IN_SECONDS,
			),
			$now
		);
		$this->assertSame( array( '2026-12-18', '2026-12-24' ), array( array_key_first( $heat ), array_key_last( $heat ) ) );
		$this->assertCount( 24, $heat['2026-12-24'] );
		$this->assertSame( 7, $heat['2026-12-24']['13']['stopped'] );
		$this->assertSame( 40, $heat['2026-12-23']['13']['stopped'] );
		$this->assertSame( 0, $heat['2026-12-23']['12']['stopped'] );
		$this->assertNull( $heat['2026-12-24']['14']['stopped'], 'Still to come' );
		$this->assertNull( $heat['2026-12-19']['13']['stopped'], 'Before counting began' );
		$this->assertSame( array( 0, 1, 2, 4 ), array( ActivityCharts::heat_level( 0, 40 ), ActivityCharts::heat_level( 1, 40 ), ActivityCharts::heat_level( 7, 40 ), ActivityCharts::heat_level( 40, 40 ) ) );

		ob_start();
		ActivityCharts::render_heat( $heat );
		$html = (string) ob_get_clean();
		$this->assertStringContainsString( 'pxol_filter%5Bwhen%5D=2026-12-24%2013', $html );
		$this->assertStringContainsString( '7 requests stopped', $html );
	}

	/**
	 * What Cloudflare® recorded is shown in its own words, escaped.
	 */
	public function test_original_values(): void {
		$event = Activity::event(
			array(
				'action'               => 'managed_challenge',
				'source'               => 'firewallCustom',
				'description'          => 'Challenge logins',
				'ruleId'               => 'abc123',
				'edgeResponseStatus'   => 403,
				'clientASNDescription' => 'EXAMPLE-NET',
				'userAgent'            => 'Mozilla <script>' . str_repeat( 'x', 300 ),
				'clientIP'             => '192.0.2.7',
			)
		);
		$this->assertStringNotContainsString( '192.0.2.7', (string) wp_json_encode( $event ) );
		$this->assertSame( 200, strlen( $event['agent'] ) );
		ob_start();
		View::original_values( $event );
		$html = (string) ob_get_clean();
		foreach ( array( 'managed_challenge', 'firewallCustom', 'abc123', 'EXAMPLE-NET', '403', 'Mozilla &lt;script&gt;' ) as $value ) {
			$this->assertStringContainsString( '<code>' . $value, $html );
		}
		$this->assertCount( 3, Activity::original( self::event() ), 'Events stored before 0.9.5' );
	}
}
