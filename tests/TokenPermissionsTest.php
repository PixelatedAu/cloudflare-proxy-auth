<?php
/**
 * Token permissions: statuses, the settings section and links to it.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock\Tests;

use Pixelated\OriginLock\Admin\View;
use Pixelated\OriginLock\Cloudflare\ApiClient;
use Pixelated\OriginLock\Cloudflare\TokenPermissions;
use Pixelated\OriginLock\Errors\ErrorCatalog;
use Pixelated\OriginLock\KeyManager;
use Pixelated\OriginLock\Scheduler;
use Pixelated\OriginLock\Settings;
use Pixelated\OriginLock\Support\Store;

/**
 * Tests for TokenPermissions.
 */
class TokenPermissionsTest extends TestCase {

	private const ZONE = 'eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee';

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
	 * Statuses come from the last read that needed each permission.
	 */
	public function test_statuses() {
		$this->connect();
		$status = static fn() => array_column( TokenPermissions::all(), 'status', 'key' );
		$this->assertSame( TokenPermissions::OK, $status()['zone_transform_rules'] );
		$this->assertSame( TokenPermissions::UNKNOWN, $status()['analytics'] );

		Scheduler::set_state(
			'security_checks',
			array(
				'time'           => 100,
				'zone_id'        => self::ZONE,
				'settings_error' => 'no_permission',
				'rules_error'    => '',
				'insights_error' => 'no_permission',
			)
		);
		Store::set(
			'pxol_activity',
			array(
				'zone_id' => self::ZONE,
				'time'    => 100,
				'error'   => 'no_permission',
			)
		);
		$this->assertSame( TokenPermissions::MISSING, $status()['zone_settings'] );
		$this->assertSame( TokenPermissions::OK, $status()['zone_waf'] );
		$this->assertSame( TokenPermissions::MISSING, $status()['zone_security_center_insights'] );
		$this->assertSame( TokenPermissions::MISSING, $status()['analytics'] );
		$this->assertCount( 3, TokenPermissions::missing() );

		// A later SSL/TLS mode read that worked means Zone Settings was added.
		Scheduler::set_state(
			'ssl_mode',
			array(
				'time'  => 200,
				'value' => 'strict',
				'error' => '',
			)
		);
		$this->assertSame( TokenPermissions::OK, $status()['zone_settings'] );
	}

	/**
	 * The section lists every permission, with steps for the missing ones.
	 */
	public function test_card() {
		ob_start();
		View::token_permissions_card();
		$this->assertSame( '', (string) ob_get_clean(), 'Not connected: no section' );

		$this->connect();
		Store::set(
			'pxol_activity',
			array(
				'zone_id' => self::ZONE,
				'time'    => 100,
				'error'   => 'no_permission',
			)
		);
		ob_start();
		View::token_permissions_card();
		$html = (string) ob_get_clean();
		$this->assertStringContainsString( 'id="' . TokenPermissions::ANCHOR . '"', $html );
		$this->assertStringContainsString( 'Zone Security Center Insights: Read</strong><br><span class="description">Under App Security. Optional', $html );
		$this->assertStringContainsString( 'How to add the missing permissions', $html );
		$this->assertStringContainsString( 'type &quot;Analytics&quot; in the &quot;Search for permission groups...&quot; field', $html );
		$this->assertStringContainsString( 'tick &quot;Read&quot; in the &quot;Analytics&quot; row (under Analytics &amp; Logs)', $html );
		$this->assertStringNotContainsString( 'type &quot;Zone WAF&quot;', $html, 'Only the missing permission' );
		$this->assertStringContainsString( 'pxol_check_permissions', $html );
	}

	/**
	 * Every missing-permission message points to the section.
	 */
	public function test_messages_link_to_section() {
		ob_start();
		View::error_entry( ErrorCatalog::get( 'cf_analytics_permission' ) );
		$html = (string) ob_get_clean();
		$this->assertStringContainsString( 'tab=key#pxol-permissions', $html );
		$this->assertSame( 1, substr_count( $html, '#pxol-permissions' ), 'One link, not two' );

		$this->assertSame(
			'See <a href="' . esc_url( TokenPermissions::url() ) . '">Token permissions (Settings &gt; Key and Cloudflare®)</a> and <a href="' . esc_url( admin_url( 'admin.php?page=pxol-settings&tab=key' ) ) . '">Settings &gt; Key and Cloudflare®</a>.',
			View::place_links( esc_html( 'See Token permissions (Settings > Key and Cloudflare®) and Settings > Key and Cloudflare®.' ) )
		);
	}
}
