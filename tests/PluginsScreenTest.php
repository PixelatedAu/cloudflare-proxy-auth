<?php
/**
 * Plugins screen restrictions for administrators who do not manage the
 * plugin, and automatic updates.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock\Tests;

use Pixelated\OriginLock\Access;
use Pixelated\OriginLock\Admin\Admin;
use Pixelated\OriginLock\Admin\PluginsScreen;
use Pixelated\OriginLock\Admin\View;
use Pixelated\OriginLock\AutoUpdates;
use Pixelated\OriginLock\Settings;

/**
 * Plugins screen tests.
 */
class PluginsScreenTest extends TestCase {

	/**
	 * A manager (named), and another administrator who is not one.
	 *
	 * @var array{manager: int, other: int}
	 */
	private array $people;

	/**
	 * Limit access to one named administrator.
	 */
	public function set_up(): void {
		parent::set_up();
		$this->people = array(
			'manager' => self::factory()->user->create(
				array(
					'role'       => 'administrator',
					'user_login' => 'secret-login',
					'first_name' => 'Jane',
					'last_name'  => 'Smith',
				)
			),
			'other'   => self::factory()->user->create( array( 'role' => 'administrator' ) ),
		);
		Settings::update( array( 'access_users' => array( $this->people['manager'] ) ) );
		delete_site_option( AutoUpdates::OPTION );
		// The test library turns automatic updates off.
		add_filter( 'automatic_updater_disabled', '__return_false', 99 );
		PluginsScreen::register();
	}

	/**
	 * Basename of the plugin.
	 */
	private function file(): string {
		return plugin_basename( \Pixelated\OriginLock\PLUGIN_FILE );
	}

	/**
	 * Only managers may deactivate it (this is what the Plugins screen and REST API check).
	 */
	public function test_deactivate_capability() {
		wp_set_current_user( $this->people['other'] );
		$this->assertFalse( current_user_can( 'deactivate_plugin', $this->file() ) );
		$this->assertTrue( current_user_can( 'deactivate_plugin', 'hello.php' ), 'Other plugins unaffected' );
		wp_set_current_user( $this->people['manager'] );
		$this->assertTrue( current_user_can( 'deactivate_plugin', $this->file() ) );

		Settings::update( array( 'access_users' => array() ) );
		wp_set_current_user( $this->people['other'] );
		$this->assertTrue( current_user_can( 'deactivate_plugin', $this->file() ), 'No restriction: every administrator' );
	}

	/**
	 * Other administrators see who manages it, by name but never by login.
	 */
	public function test_managed_by_links() {
		wp_set_current_user( $this->people['other'] );
		$links = Admin::action_links( array( 'deactivate' => '<a>Deactivate</a>' ) );
		$this->assertArrayNotHasKey( 'deactivate', $links );
		$this->assertStringContainsString( 'Managed by Jane Smith', $links['pxol_managed_by'] );
		$this->assertStringNotContainsString( 'secret-login', $links['pxol_managed_by'] );

		$nameless = self::factory()->user->create(
			array(
				'role'       => 'administrator',
				'user_login' => 'nameless-login',
			)
		);
		Settings::update(
			array(
				'access_roles' => array( 'editor' ),
				'access_users' => array( $this->people['manager'], $nameless ),
			)
		);
		self::factory()->user->create( array( 'role' => 'editor' ) );
		$label = Access::managers_label();
		$this->assertSame( 'Editor (role), Jane Smith, and 1 other person', $label );

		wp_set_current_user( $this->people['manager'] );
		$links = Admin::action_links( array( 'deactivate' => '<a>Deactivate</a>' ) );
		$this->assertArrayHasKey( 'deactivate', $links );
		$this->assertArrayNotHasKey( 'pxol_managed_by', $links );
	}

	/**
	 * Updating or replacing it is refused for others, but not for managers
	 * or automatic updates.
	 */
	public function test_upgrade_guard() {
		require_once ABSPATH . 'wp-admin/includes/class-wp-upgrader.php';
		$source = '/tmp/upgrade/' . basename( dirname( \Pixelated\OriginLock\PLUGIN_FILE ) ) . '/';
		$extra  = array( 'plugin' => $this->file() );

		wp_set_current_user( $this->people['other'] );
		$refused = PluginsScreen::guard_upgrade( $source, '', null, $extra );
		$this->assertWPError( $refused );
		$this->assertStringContainsString( 'Jane Smith', $refused->get_error_message() );
		$this->assertWPError( PluginsScreen::guard_upgrade( $source, '', null, array( 'type' => 'plugin' ) ), 'Upload to replace' );
		$this->assertSame( '/tmp/upgrade/other/', PluginsScreen::guard_upgrade( '/tmp/upgrade/other/', '', null, array( 'plugin' => 'other/other.php' ) ) );

		$automatic = new \Plugin_Upgrader( new \Automatic_Upgrader_Skin() );
		$this->assertSame( $source, PluginsScreen::guard_upgrade( $source, '', $automatic, $extra ) );

		wp_set_current_user( 0 );
		$this->assertSame( $source, PluginsScreen::guard_upgrade( $source, '', null, $extra ), 'Background' );

		wp_set_current_user( $this->people['manager'] );
		$this->assertSame( $source, PluginsScreen::guard_upgrade( $source, '', null, $extra ) );
	}

	/**
	 * Others cannot change its automatic updates; their other choices stand.
	 */
	public function test_auto_update_choice_kept() {
		wp_set_current_user( $this->people['other'] );
		update_site_option( AutoUpdates::OPTION, array( 'hello.php', $this->file() ) );
		$this->assertSame( array( 'hello.php' ), get_site_option( AutoUpdates::OPTION ), 'Turned on: refused' );

		wp_set_current_user( $this->people['manager'] );
		AutoUpdates::set( true );
		$this->assertTrue( AutoUpdates::enabled() );

		wp_set_current_user( $this->people['other'] );
		update_site_option( AutoUpdates::OPTION, array() );
		$this->assertTrue( AutoUpdates::enabled(), 'Turned off: refused' );
		$this->assertSame( '<span class="pxol-auto-update-note">Auto-updates enabled</span>', PluginsScreen::auto_update_html( '<a>Disable</a>', $this->file() ) );
		$this->assertSame( '<a>x</a>', PluginsScreen::auto_update_html( '<a>x</a>', 'hello.php' ) );

		wp_set_current_user( $this->people['manager'] );
		AutoUpdates::set( false );
		$this->assertFalse( AutoUpdates::enabled() );
	}

	/**
	 * The update row says who can update it, in place of "update now".
	 */
	public function test_update_row() {
		require_once ABSPATH . 'wp-admin/includes/update.php';
		require_once ABSPATH . 'wp-admin/includes/class-wp-plugins-list-table.php';
		set_current_screen( 'plugins' );
		$file = $this->file();
		set_site_transient(
			'update_plugins',
			(object) array(
				'response' => array(
					$file => (object) array(
						'slug'        => 'pixelated-origin-lock',
						'new_version' => '9.9.9',
						'package'     => 'https://example.com/p.zip',
					),
				),
			)
		);
		add_action( "after_plugin_row_{$file}", 'wp_plugin_update_row', 10, 2 );
		wp_set_current_user( $this->people['other'] );
		ob_start();
		do_action( "after_plugin_row_{$file}", $file, array( 'Name' => 'Pixelated Origin Lock for Cloudflare' ) );
		$html = (string) ob_get_clean();
		$this->assertStringContainsString( 'new version of Pixelated Origin Lock for Cloudflare available (9.9.9). Only Jane Smith can update it.', $html );
		$this->assertStringNotContainsString( 'update-link', $html );
		$this->assertSame( 1, substr_count( $html, '<tr' ) );

		$hidden = PluginsScreen::without_update( get_site_transient( 'update_plugins' ) );
		$this->assertArrayNotHasKey( $file, $hidden->response );
		$this->assertArrayHasKey( $file, get_site_transient( 'update_plugins' )->response, 'Stored value untouched' );
	}

	/**
	 * Access tab card: recommended when access is restricted.
	 */
	public function test_card() {
		$render = static function (): string {
			ob_start();
			View::auto_updates_card();
			return (string) ob_get_clean();
		};
		$html   = $render();
		$this->assertStringContainsString( 'Recommended', $html );
		$this->assertStringContainsString( 'Turn on automatic updates', $html );

		wp_set_current_user( $this->people['manager'] );
		AutoUpdates::set( true );
		$html = $render();
		$this->assertStringNotContainsString( 'Recommended', $html );
		$this->assertStringContainsString( 'Turn off automatic updates', $html );

		add_filter( 'automatic_updater_disabled', '__return_true', 100 );
		$this->assertStringContainsString( 'Automatic updates are turned off on this site', $render() );
		$this->expectException( \Pixelated\OriginLock\Errors\OriginLockException::class );
		AutoUpdates::set( true );
	}
}
