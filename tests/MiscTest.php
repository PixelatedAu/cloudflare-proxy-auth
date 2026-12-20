<?php
/**
 * Settings, access, logging, errors, detection helpers.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock\Tests;

use Pixelated\OriginLock\Access;
use Pixelated\OriginLock\Errors\ErrorCatalog;
use Pixelated\OriginLock\Logger;
use Pixelated\OriginLock\Notices;
use Pixelated\OriginLock\Probe;
use Pixelated\OriginLock\Server\Environment;
use Pixelated\OriginLock\Settings;

/**
 * Smaller units.
 */
class MiscTest extends TestCase {

	/**
	 * Settings are sanitised.
	 */
	public function test_settings_sanitize() {
		$clean = Settings::sanitize(
			array(
				'mode'               => 'evil',
				'header_name'        => 'Host',
				'server_ips'         => array( '127.0.0.1', '203.0.113.5', 'bad', '203.0.113.5', '2001:0db8::1' ),
				'log_retention_days' => -5,
				'cf_zone_id'         => 'not-a-zone',
				'cf_rule_hosts'      => array( 'Example.COM', 'bad host', '' ),
			)
		);
		$this->assertSame( 'off', $clean['mode'] );
		$this->assertSame( 'X-Origin-Auth', $clean['header_name'] );
		$this->assertSame( array( '203.0.113.5', '2001:db8::1' ), $clean['server_ips'] );
		$this->assertSame( 1, $clean['log_retention_days'] );
		$this->assertSame( '', $clean['cf_zone_id'] );
		$this->assertSame( array( 'example.com' ), $clean['cf_rule_hosts'] );
		$this->assertTrue( Settings::is_valid_header_name( 'X-Pixelated-Auth' ) );
		$this->assertFalse( Settings::is_valid_header_name( 'CF-Connecting-IP' ) );
		$this->assertFalse( Settings::is_valid_header_name( 'X Bad' ) );
	}

	/**
	 * Default retention is 30 days.
	 */
	public function test_default_retention() {
		$this->assertSame( 30, Settings::get( 'log_retention_days' ) );
	}

	/**
	 * Access lists, including the anti-orphan fallback.
	 */
	public function test_access() {
		$admin  = self::factory()->user->create_and_get( array( 'role' => 'administrator' ) );
		$editor = self::factory()->user->create_and_get( array( 'role' => 'editor' ) );

		$this->assertTrue( Access::user_allowed( $admin, array(), array(), true ), 'Admins by default' );
		$this->assertFalse( Access::user_allowed( $editor, array(), array(), false ) );
		$this->assertTrue( Access::user_allowed( $editor, array( 'editor' ), array(), false ) );
		$this->assertFalse( Access::user_allowed( $admin, array(), array( $editor->ID ), true ), 'Only listed users' );
		$this->assertTrue( Access::user_allowed( $editor, array(), array( $editor->ID ), false ) );
		$this->assertTrue( Access::user_allowed( $admin, array(), array( 999999 ), true ), 'Falls back to admins if nobody matches' );

		Settings::update( array( 'access_users' => array( $editor->ID ) ) );
		wp_set_current_user( $editor->ID );
		$this->assertTrue( current_user_can( Access::CAP ) );
		wp_set_current_user( $admin->ID );
		$this->assertFalse( current_user_can( Access::CAP ) );
	}

	/**
	 * Logging honours the threshold, redacts secrets and purges old rows.
	 */
	public function test_logger() {
		Settings::update( array( 'log_level' => 'info' ) );
		$this->assertSame( 0, Logger::log( Logger::DEBUG, Logger::CH_SYSTEM, 'hidden' ) );
		$id = Logger::log(
			Logger::INFO,
			Logger::CH_SYSTEM,
			'shown',
			array(
				'token'  => 'abc',
				'nested' => array( 'key' => 'k' ),
			)
		);
		$this->assertGreaterThan( 0, $id );

		$found = Logger::query( array( 'search' => 'shown' ) );
		$this->assertSame( 1, $found['total'] );
		$this->assertStringNotContainsString( 'abc', $found['items'][0]->context );
		$this->assertStringContainsString( '[redacted]', $found['items'][0]->context );

		global $wpdb;
		$wpdb->update( Logger::table(), array( 'created_at' => gmdate( 'Y-m-d H:i:s', time() - 40 * DAY_IN_SECONDS ) ), array( 'id' => $id ) );
		Logger::log( Logger::INFO, Logger::CH_SYSTEM, 'recent' );
		$this->assertSame( 1, Logger::purge( 30 ) );
		$this->assertSame( 1, Logger::query( array() )['total'] );
	}

	/**
	 * Blocked requests: every one counted, new log entries capped a minute.
	 */
	public function test_blocked_rate_limit() {
		$uri = $_SERVER['REQUEST_URI'] ?? null; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput -- Saved to restore after the test.
		for ( $i = 0; $i < Logger::BLOCKED_PER_MINUTE + 10; $i++ ) {
			$_SERVER['REQUEST_URI'] = '/probe-' . $i;
			Logger::blocked( 'blocked', array() );
		}
		$this->assertSame( Logger::BLOCKED_PER_MINUTE, Logger::query( array( 'search' => 'blocked' ) )['total'] - 1, 'The cap, plus one warning' );
		$this->assertSame( Logger::BLOCKED_PER_MINUTE + 10, Logger::blocked_since( time() - HOUR_IN_SECONDS ), 'Every request counted' );

		// Past the cap, a repeat of an entry already listed is still added to it.
		$_SERVER['REQUEST_URI'] = '/probe-0';
		Logger::blocked( 'blocked', array() );
		$rows = Logger::query( array( 'search' => '/probe-0' ) )['items'];
		$this->assertSame( 2, (int) $rows[0]->repeats );
		$_SERVER['REQUEST_URI'] = $uri;
	}

	/**
	 * The same blocked request within a minute is one entry with a count.
	 */
	public function test_blocked_repeats_fold() {
		$uri                    = $_SERVER['REQUEST_URI'] ?? null; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput -- Saved to restore after the test.
		$_SERVER['REQUEST_URI'] = '/wp-login.php';
		for ( $i = 0; $i < 5; $i++ ) {
			Logger::blocked( 'Blocked a request from 192.0.2.1 (no key).', array( 'method' => 'POST' ) );
		}
		Logger::blocked( 'Blocked a request from 192.0.2.1 (no key).', array( 'method' => 'GET' ) );
		$_SERVER['REQUEST_URI'] = $uri;

		$items = Logger::query( array( 'channel' => Logger::CH_ENFORCEMENT ) )['items'];
		$this->assertCount( 2, $items, 'POST and GET are different requests' );
		$post = 'GET' === json_decode( $items[0]->context, true )['method'] ? $items[1] : $items[0];
		$this->assertSame( 5, (int) $post->repeats );
		$this->assertSame( 'Blocked a request from 192.0.2.1 (no key). (5 times that minute)', Logger::shown_message( $post ) );
		$this->assertSame( 6, Logger::blocked_since( time() - HOUR_IN_SECONDS ) );
		$hours = Logger::blocked_hourly( time() - HOUR_IN_SECONDS );
		$this->assertSame( array( intdiv( time(), HOUR_IN_SECONDS ) * HOUR_IN_SECONDS => 6 ), $hours );
	}

	/**
	 * With logging of blocked requests off, they are still counted for the charts.
	 */
	public function test_blocked_counted_when_not_logged() {
		Logger::blocked( 'blocked', array(), false );
		$this->assertSame( 0, Logger::query( array( 'channel' => Logger::CH_ENFORCEMENT ) )['total'] );
		$this->assertSame( 1, Logger::blocked_since( time() - HOUR_IN_SECONDS ) );
	}

	/**
	 * Upgrading from the first schema counts the blocked requests already logged.
	 */
	public function test_upgrade_backfills_counts() {
		global $wpdb;
		$counts = Logger::counts_table();
		$wpdb->query( "DELETE FROM {$counts}" ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Test.
		Logger::log( Logger::NOTICE, Logger::CH_ENFORCEMENT, 'Blocked a request.' );
		Logger::log( Logger::NOTICE, Logger::CH_ENFORCEMENT, 'Blocked another request.' );
		Logger::log( Logger::WARNING, Logger::CH_ENFORCEMENT, 'More than 30 requests were blocked this minute.' );
		Logger::log( Logger::NOTICE, Logger::CH_SYSTEM, 'Something else.' );
		$this->assertSame( 0, Logger::blocked_since( time() - HOUR_IN_SECONDS ) );

		\Pixelated\OriginLock\Support\Store::set( 'pxol_db_version', 1, true );
		\Pixelated\OriginLock\Schema::maybe_upgrade();
		$this->assertSame( 2, Logger::blocked_since( time() - HOUR_IN_SECONDS ) );
		$this->assertSame( \Pixelated\OriginLock\Schema::VERSION, (int) \Pixelated\OriginLock\Support\Store::get( 'pxol_db_version' ) );
	}

	/**
	 * Scrolling tables: a named, focusable region and an expand button tied to its section.
	 */
	public function test_scroll_table_markup() {
		ob_start();
		\Pixelated\OriginLock\Admin\ScrollTable::open( 'pxol-list-paths', 'Top addresses' );
		echo '<table></table>';
		\Pixelated\OriginLock\Admin\ScrollTable::close();
		$html = (string) ob_get_clean();
		$this->assertStringContainsString( '<h3 id="pxol-list-paths-title">Top addresses</h3>', $html );
		$this->assertStringContainsString( 'aria-expanded="false" aria-controls="pxol-list-paths" hidden', $html );
		$this->assertStringContainsString( 'Expand &quot;Top addresses&quot;</span>', $html );
		$this->assertStringContainsString( 'class="pxol-scroll is-fixed" role="region" tabindex="0" aria-labelledby="pxol-list-paths-title"', $html );
		$this->assertSame( substr_count( $html, '<div' ), substr_count( $html, '</div>' ) );
	}

	/**
	 * Unexpected errors are logged with a reference and fire the reporting hook.
	 */
	public function test_unexpected_error_logging() {
		$seen = null;
		add_action(
			'pxol_unexpected_error',
			static function ( $id ) use ( &$seen ) {
				$seen = $id;
			}
		);
		$id = Logger::exception( new \LogicException( 'boom' ) );
		$this->assertSame( $id, $seen );
		$rendered = ErrorCatalog::get(
			'unknown',
			array(
				'detail' => 'boom',
				'log_id' => $id,
			)
		);
		$this->assertStringContainsString( '#' . $id, $rendered['explanation'] );
	}

	/**
	 * Every catalogue entry is complete and placeholders are filled.
	 */
	public function test_error_catalog_complete() {
		foreach ( ErrorCatalog::codes() as $code ) {
			$entry = ErrorCatalog::get( $code );
			$this->assertNotEmpty( $entry['title'], $code );
			$this->assertNotEmpty( $entry['explanation'], $code );
			$this->assertNotEmpty( $entry['fix'], $code );
			$this->assertContains( $entry['severity'], array( 'critical', 'error', 'warning', 'info' ), $code );
		}
		$entry = ErrorCatalog::get(
			'htaccess_not_writable',
			array(
				'file'     => '/x/.htaccess',
				'php_user' => 'www',
			)
		);
		$this->assertStringContainsString( '/x/.htaccess', $entry['explanation'] );
		$this->assertStringContainsString( 'www', implode( ' ', $entry['fix'] ) );
		$this->assertSame( 'unknown', ErrorCatalog::get( 'no-such-code' )['code'] );
	}

	/**
	 * Every code the plugin throws or records exists in the catalogue.
	 */
	public function test_all_used_codes_exist() {
		$root  = dirname( __DIR__ ) . '/includes';
		$files = new \RecursiveIteratorIterator( new \RecursiveDirectoryIterator( $root ) );
		foreach ( $files as $file ) {
			if ( 'php' !== $file->getExtension() ) {
				continue;
			}
			$source = file_get_contents( $file->getPathname() );
			preg_match_all( "/(?:OriginLockException\(|Notices::add\(|Notices::flash\( 'error', )\s*'([a-z_]+)'/", $source, $m );
			foreach ( $m[1] as $code ) {
				$this->assertTrue( ErrorCatalog::has( $code ), "Missing catalogue entry: {$code}" );
			}
		}
	}

	/**
	 * Notices store and render.
	 */
	public function test_notices() {
		Notices::add( 'no_egress', array( 'host' => 'api.cloudflare.com' ) );
		Notices::add( 'htaccess_self_test_failed', array( 'status' => 'HTTP 403' ) );
		$rendered = Notices::rendered();
		$this->assertSame( 'htaccess_self_test_failed', $rendered[0]['code'], 'Critical first' );
		$this->assertStringContainsString( 'api.cloudflare.com', $rendered[1]['explanation'] );
		Notices::remove( 'no_egress' );
		$this->assertCount( 1, Notices::all() );
	}

	/**
	 * Server detection.
	 */
	public function test_environment() {
		$this->assertSame( 'apache', Environment::server( array( 'SERVER_SOFTWARE' => 'Apache/2.4' ) ) );
		$this->assertSame( 'litespeed', Environment::server( array( 'SERVER_SOFTWARE' => 'LiteSpeed' ) ) );
		$this->assertSame(
			'openlitespeed',
			Environment::server(
				array(
					'SERVER_SOFTWARE' => 'LiteSpeed',
					'LSWS_EDITION'    => 'Openlitespeed 1.7.19',
				)
			)
		);
		$this->assertSame( 'nginx', Environment::server( array( 'SERVER_SOFTWARE' => 'nginx/1.25' ) ) );
		$this->assertSame( 'unknown', Environment::server( array() ) );
		$this->assertTrue( Environment::supports_htaccess( 'openlitespeed' ) );
		$this->assertFalse( Environment::supports_htaccess_require( 'openlitespeed' ) );
	}

	/**
	 * Probe observations, including LiteSpeed-style address rewriting.
	 */
	public function test_probe_observe() {
		$direct = Probe::observe( array( 'REMOTE_ADDR' => '203.0.113.9' ) );
		$this->assertFalse( $direct['via_cloudflare'] );
		$this->assertFalse( $direct['ip_rewritten'] );

		$cf = Probe::observe(
			array(
				'REMOTE_ADDR' => '162.158.1.1',
				'HTTP_CF_RAY' => 'x',
			)
		);
		$this->assertTrue( $cf['via_cloudflare'] );
		$this->assertTrue( $cf['remote_is_cf'] );
		$this->assertFalse( $cf['ip_rewritten'] );

		$rewritten = Probe::observe(
			array(
				'REMOTE_ADDR'           => '203.0.113.9',
				'HTTP_CF_RAY'           => 'x',
				'HTTP_CF_CONNECTING_IP' => '203.0.113.9',
			)
		);
		$this->assertTrue( $rewritten['via_cloudflare'] );
		$this->assertTrue( $rewritten['ip_rewritten'] );
		$this->assertTrue( $rewritten['rewrite_confirmed'] );
	}
}
