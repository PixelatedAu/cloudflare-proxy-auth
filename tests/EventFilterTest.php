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
			array( 'since' => '3600' ),
			array( 'since' => '5', 'other' => 'x', 'country' => array( 'US' ) ), // phpcs:ignore WordPress.Arrays.ArrayDeclarationSpacing.AssociativeArrayFound -- Short list.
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
		) as $name => $value ) {
			$this->assertFalse( ( new EventFilter( array( $name => $value ) ) )->matches( $event ), $name );
		}
		$this->assertFalse( ( new EventFilter( array( 'since' => '3600' ) ) )->matches( self::event( array( 'time' => time() - 4000 ) ) ) );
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
		LatestTable::render( Activity::repeats( $rows ), 2, new EventFilter( array( 'country' => 'AU' ) ), static fn() => 'now' );
		$html = (string) ob_get_clean();
		$this->assertSame( 60, substr_count( $html, '<tr data-time' ) );
		$this->assertSame( 5, preg_match_all( '/<tr data-time[^>]*(class="alternate"|"US")?>/', (string) preg_replace( '/<tr data-time[^>]* hidden>/', '', $html ) ) );
		$this->assertStringContainsString( '26–30 of 30', $html );
		$this->assertStringContainsString( 'pxol_filter%5Bcountry%5D=AU', $html );
		$this->assertMatchesRegularExpression( '/<option value="AU" *selected/', $html );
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
			self::event( array( 'country' => 'AU' ) ),
			self::event( array( 'action' => 'log' ) ),
		);
		$rows   = CsvExport::activity_rows( 'latest', $events, new EventFilter( array( 'country' => 'US' ) ) );
		$this->assertCount( 3, $rows, 'A header, and repeats are not folded.' );
		$this->assertCount( 9, $rows[0] );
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
}
