<?php
/**
 * Setup wizard choices and links.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock\Tests;

use Pixelated\OriginLock\Admin\Admin;
use Pixelated\OriginLock\Admin\Wizard;
use Pixelated\OriginLock\Cloudflare\DashboardLinks;
use Pixelated\OriginLock\Errors\ErrorCatalog;
use Pixelated\OriginLock\Settings;

/**
 * Wizard tests.
 */
class WizardTest extends TestCase {

	/**
	 * Big choices start empty, unless only one option is available.
	 */
	public function test_no_default_until_chosen() {
		$this->assertSame( '', Wizard::selected( 'key_source', array( Settings::KEY_SOURCE_API, Settings::KEY_SOURCE_MANUAL ) ) );
		$this->assertSame( '', Wizard::selected( 'layer', array( Settings::LAYER_HTACCESS, Settings::LAYER_PHP ) ) );
		$this->assertSame( Settings::LAYER_PHP, Wizard::selected( 'layer', array( Settings::LAYER_PHP ) ), 'Only one option: preselected' );
	}

	/**
	 * A choice is remembered when moving back and forth.
	 */
	public function test_choice_is_remembered() {
		Settings::update( array( 'key_source' => Settings::KEY_SOURCE_API ) );
		Wizard::mark_chosen( array( 'key_source' ) );
		$this->assertSame( Settings::KEY_SOURCE_API, Wizard::selected( 'key_source', array( Settings::KEY_SOURCE_API, Settings::KEY_SOURCE_MANUAL ) ) );
		$this->assertSame( '', Wizard::selected( 'method', array( Settings::METHOD_KEY, Settings::METHOD_IP ) ), 'Other choices stay empty' );
	}

	/**
	 * After the wizard was completed, saved settings count as chosen.
	 */
	public function test_completed_wizard_shows_saved_values() {
		Settings::update(
			array(
				'wizard_completed' => true,
				'layer'            => Settings::LAYER_HTACCESS,
			)
		);
		$this->assertSame( Settings::LAYER_HTACCESS, Wizard::selected( 'layer', array( Settings::LAYER_HTACCESS, Settings::LAYER_PHP ) ) );
	}

	/**
	 * The key step only applies to the header method, and steps are numbered without gaps.
	 */
	public function test_steps_and_numbers() {
		$this->assertArrayHasKey( 'key', Wizard::steps() );
		$this->assertSame( 5, Wizard::number( 'key' ) );
		$this->assertSame( 'key', Wizard::next_step( 'server' ) );
		$this->assertSame( 'key_source', Wizard::required_field( 'key' ) );

		Settings::update( array( 'method' => Settings::METHOD_IP ) );
		Wizard::mark_chosen( array( 'method' ) );
		$this->assertArrayNotHasKey( 'key', Wizard::steps() );
		$this->assertSame( 'connect', Wizard::next_step( 'server' ) );
		$this->assertSame( 5, Wizard::number( 'connect' ) );
		$this->assertSame( 'server', Wizard::previous_step( 'connect' ) );
	}

	/**
	 * Cloudflare dashboard links are deep links and errors carry them.
	 */
	public function test_dashboard_links() {
		$this->assertStringStartsWith( 'https://dash.cloudflare.com/', DashboardLinks::url( DashboardLinks::TRANSFORM_RULES ) );
		$this->assertStringContainsString( ':zone', DashboardLinks::url( DashboardLinks::TRANSFORM_RULES ) );
		$this->assertStringContainsString( 'target="_blank"', DashboardLinks::html( DashboardLinks::API_TOKENS ) );
		$this->assertSame( DashboardLinks::API_TOKENS, ErrorCatalog::get( 'cf_token_invalid' )['link'] );
		$this->assertSame( '', ErrorCatalog::get( 'no_egress' )['link'] );
	}

	/**
	 * Once set up, the wizard leaves the menu and is offered on Settings instead.
	 */
	public function test_wizard_reached_from_settings_once_set_up() {
		global $submenu, $plugin_page;
		wp_set_current_user( self::factory()->user->create( array( 'role' => 'administrator' ) ) );
		$menu_slugs    = static function (): array {
			global $submenu;
			$submenu = array(); // phpcs:ignore WordPress.WP.GlobalVariablesOverride.Prohibited -- Fresh menu for the test.
			Admin::menu();
			return array_column( $submenu[ Admin::PAGE_DASHBOARD ] ?? array(), 2 );
		};
		$settings_page = static function (): string {
			ob_start();
			Admin::render_settings();
			return (string) ob_get_clean();
		};

		$this->assertFalse( Admin::configured() );
		$this->assertContains( Admin::PAGE_WIZARD, $menu_slugs() );
		$this->assertStringNotContainsString( 'Run the Setup Wizard Again', $settings_page() );

		Settings::update( array( 'wizard_completed' => true ) );
		$this->assertTrue( Admin::configured() );
		$this->assertNotContains( Admin::PAGE_WIZARD, $menu_slugs() );
		$this->assertContains( Admin::PAGE_SETTINGS, $menu_slugs() );
		$this->assertSame( Admin::PAGE_WIZARD, array_column( $submenu[''] ?? array(), 2 )[0] ?? '', 'Still registered, without a menu item' );
		$html = $settings_page();
		$this->assertStringContainsString( 'Run the Setup Wizard Again', $html );
		$this->assertLessThan( strpos( $html, 'nav-tab-wrapper' ), strpos( $html, 'Run the Setup Wizard Again' ), 'Above the tabs' );

		$plugin_page = Admin::PAGE_WIZARD; // phpcs:ignore WordPress.WP.GlobalVariablesOverride.Prohibited -- Simulates the wizard screen.
		$this->assertSame( Admin::PAGE_SETTINGS, Admin::wizard_menu_item( null ) );
		$this->assertSame( Admin::PAGE_DASHBOARD, Admin::wizard_parent( 'admin.php' ) );
		$plugin_page = Admin::PAGE_LOGS; // phpcs:ignore WordPress.WP.GlobalVariablesOverride.Prohibited -- Another screen.
		$this->assertSame( 'x', Admin::wizard_menu_item( 'x' ) );
		$plugin_page = null; // phpcs:ignore WordPress.WP.GlobalVariablesOverride.Prohibited -- Reset.
	}
}
