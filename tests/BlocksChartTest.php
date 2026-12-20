<?php
/**
 * Blocked requests chart on the WordPress dashboard widget.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock\Tests;

use Pixelated\OriginLock\Admin\BlocksChart;
use Pixelated\OriginLock\Admin\DashboardWidget;
use Pixelated\OriginLock\Cloudflare\Activity;
use Pixelated\OriginLock\Logger;
use Pixelated\OriginLock\Settings;
use Pixelated\OriginLock\Support\Store;

/**
 * Chart tests.
 */
class BlocksChartTest extends TestCase {

	/**
	 * The scale is a round number at or above the largest day.
	 */
	public function test_scale() {
		$this->assertSame( 4, BlocksChart::scale( 0 ) );
		$this->assertSame( 10, BlocksChart::scale( 7 ) );
		$this->assertSame( 20, BlocksChart::scale( 11 ) );
		$this->assertSame( 100, BlocksChart::scale( 95 ) );
		$this->assertSame( 500, BlocksChart::scale( 201 ) );
		$this->assertSame( 1000, BlocksChart::scale( 1000 ) );
	}

	/**
	 * Cloudflare's blocks stack with Origin Lock's own, with a legend, totals and a table.
	 */
	public function test_widget_shows_two_weeks() {
		$now = time();
		Store::set(
			Activity::OPTION,
			array(
				'zone_id' => '',
				'zone'    => 'example.org',
				'time'    => $now,
				'fetched' => $now,
				'error'   => '',
				'day'     => array(
					'blocked'    => 12,
					'challenged' => 0,
					'total'      => 100,
				),
				'hours'   => array( $now - $now % HOUR_IN_SECONDS => 12 ),
				'since'   => $now - WEEK_IN_SECONDS,
			)
		);
		Logger::blocked( 'Blocked a request that did not come through Cloudflare.', array() );
		Settings::update( array( 'mode' => Settings::MODE_ENFORCE ) );
		wp_set_current_user( self::factory()->user->create( array( 'role' => 'administrator' ) ) );

		$series = BlocksChart::series();
		$this->assertSame( array( 'cloudflare', 'origin' ), array_keys( $series ) );
		$this->assertCount( 14, $series['cloudflare']['days'] );
		$this->assertSame( 12, end( $series['cloudflare']['days'] ) );
		$this->assertNull( reset( $series['cloudflare']['days'] ), 'Older than the history: no data yet' );
		$this->assertSame( 1, array_sum( array_filter( $series['origin']['days'] ) ) );

		ob_start();
		DashboardWidget::render();
		$html = (string) ob_get_clean();
		$this->assertStringContainsString( 'Blocked requests, last 14 days', $html );
		$this->assertStringContainsString( 'Bypassed Cloudflare®*', $html );
		$this->assertStringContainsString( 'Bypassed Cloudflare® (24 hours)*', $html );
		$this->assertStringContainsString( 'Origin Lock blocked them unless', $html );
		$this->assertStringContainsString( 'channel=enforcement', $html );
		$this->assertSame( 14, preg_match_all( '/class="pxol-chart-col[ "]/', $html ) );
		$this->assertStringContainsString( '<div class="screen-reader-text"><table>', $html );
		$this->assertStringContainsString( 'no data yet', $html );
		$this->assertMatchesRegularExpression( '/pxol-s1" style="height:60%"/', $html, '12 of a scale of 20' );
	}

	/**
	 * The footnote follows whether blocking is on, and only managers get the log link.
	 */
	public function test_footnote() {
		wp_set_current_user( self::factory()->user->create( array( 'role' => 'administrator' ) ) );
		Settings::update( array( 'mode' => Settings::MODE_ENFORCE ) );
		$on = BlocksChart::footnote();
		$this->assertStringContainsString( 'Origin Lock blocked them unless Origin Lock protection was off, in monitor mode or paused.', $on );
		$this->assertStringContainsString( 'Each one is listed in <a href=', $on );
		$this->assertStringContainsString( 'Origin Lock &gt; Logs (channel &quot;Blocking&quot;)</a>', $on );

		Settings::update( array( 'mode' => Settings::MODE_MONITOR ) );
		$this->assertStringContainsString( 'bypassing the Cloudflare® firewall because protection was off, in monitor mode or paused.', BlocksChart::footnote() );

		Settings::update(
			array(
				'mode'  => Settings::MODE_ENFORCE,
				'layer' => Settings::LAYER_HTACCESS,
			)
		);
		$this->assertStringContainsString( 'Requests the web server refuses through .htaccess never reach WordPress', BlocksChart::footnote() );
		Settings::update( array( 'log_blocked' => false ) );
		$this->assertStringNotContainsString( 'Each one is listed', BlocksChart::footnote(), 'Not logged: nothing to point to' );
		Settings::update( array( 'log_blocked' => true ) );

		wp_set_current_user( self::factory()->user->create( array( 'role' => 'editor' ) ) );
		$this->assertStringNotContainsString( 'Logs', BlocksChart::footnote(), 'People who cannot open the log are not sent there' );
	}

	/**
	 * Nothing to draw: no chart.
	 */
	public function test_nothing_to_show() {
		ob_start();
		BlocksChart::render(
			array(
				'origin' => array(
					'label' => 'Blocked',
					'days'  => array(
						'2026-01-01' => null,
						'2026-01-02' => null,
					),
				),
			)
		);
		$this->assertSame( '', ob_get_clean() );
	}
}
