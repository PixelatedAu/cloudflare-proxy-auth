<?php
/**
 * Changelog parsing, the dashboard card and the "updated" notice.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock\Tests;

use Pixelated\OriginLock\Admin\Admin;
use Pixelated\OriginLock\Admin\View;
use Pixelated\OriginLock\Changelog;
use Pixelated\OriginLock\Notices;
use Pixelated\OriginLock\Settings;
use Pixelated\OriginLock\Support\Store;
use const Pixelated\OriginLock\VERSION;

/**
 * Changelog tests.
 */
class ChangelogTest extends TestCase {

	/**
	 * Use the real readme unless a test overrides it.
	 */
	public function set_up(): void {
		parent::set_up();
		Changelog::$readme_override = null;
		Changelog::reset();
	}

	/**
	 * Restore the real readme.
	 */
	public function tear_down(): void {
		Changelog::$readme_override = null;
		Changelog::reset();
		parent::tear_down();
	}

	/**
	 * A sample readme with releases around the running version.
	 */
	private function sample_readme(): void {
		$file = sys_get_temp_dir() . '/pxol-readme-' . wp_generate_password( 6, false ) . '.txt';
		file_put_contents(
			$file,
			"=== Test ===\r\n\r\n== Changelog ==\r\n\r\n= 99.0.0 =\r\n* New: from the future.\r\n\r\n= " . VERSION . " =\r\n* **Changed:** something you will notice.\r\n* New: a small addition.\r\n* Fix: a typo.\r\n\r\n= 0.0.2 =\r\n* **Removed the old switch.**\r\n* Plain item without a type.\r\n\r\n= 0.0.1 =\r\n* First release.\r\n\r\n== Upgrade Notice ==\r\n\r\n= 0.0.2 =\r\nNot a changelog item.\r\n"
		);
		Changelog::$readme_override = $file;
		Changelog::reset();
	}

	/**
	 * The real readme parses, and its newest entry is this version.
	 */
	public function test_real_readme() {
		$releases = Changelog::releases();
		$this->assertNotEmpty( $releases );
		$this->assertSame( VERSION, $releases[0]['version'], 'readme.txt needs a changelog entry for the version being released.' );
		$this->assertNotEmpty( $releases[0]['items'] );
		$this->assertNotEmpty( array_filter( $releases[0]['items'], static fn( $i ) => $i['highlight'] ) );
		foreach ( $releases as $release ) {
			foreach ( $release['items'] as $item ) {
				$this->assertStringNotContainsString( '**', $item['text'] );
			}
		}
	}

	/**
	 * Types, highlights and section boundaries.
	 */
	public function test_parse() {
		$this->sample_readme();
		$releases = Changelog::releases();
		$this->assertSame( array( '99.0.0', VERSION, '0.0.2', '0.0.1' ), array_column( $releases, 'version' ) );

		$items = $releases[1]['items'];
		$this->assertSame(
			array(
				'text'      => 'Something you will notice.',
				'type'      => 'changed',
				'highlight' => true,
			),
			$items[0]
		);
		$this->assertSame( 'new', $items[1]['type'] );
		$this->assertFalse( $items[1]['highlight'] );
		$this->assertSame( 'fixed', $items[2]['type'] );
		$this->assertSame( 'Removed the old switch.', $releases[2]['items'][0]['text'] );
		$this->assertTrue( $releases[2]['items'][0]['highlight'] );
		$this->assertSame( '', $releases[2]['items'][1]['type'] );
		$this->assertCount( 1, $releases[3]['items'] );

		$this->assertSame( array(), Changelog::parse( "=== No changelog ===\n" ) );
	}

	/**
	 * Releases since a version: never ones newer than the installed version.
	 */
	public function test_since() {
		$this->sample_readme();
		$this->assertSame( array( VERSION, '0.0.2' ), array_column( Changelog::since( '0.0.1' ), 'version' ) );
		$this->assertSame( array( VERSION ), array_column( Changelog::since( '0.0.2' ), 'version' ) );
		$this->assertSame( array( VERSION ), array_column( Changelog::since( '' ), 'version' ) );
		$this->assertSame( array(), Changelog::since( VERSION ) );
	}

	/**
	 * Fresh install: no notice. Update: notice. Same version or downgrade: none.
	 */
	public function test_update_detection() {
		// Fresh install: activation records the version first.
		Changelog::on_activate();
		Settings::update( array() );
		Changelog::maybe_flag_update();
		$this->assertArrayNotHasKey( Changelog::NOTICE, Notices::all() );
		$this->assertSame( VERSION, Store::get( Changelog::OPTION ) );

		// Update from an older recorded version.
		Store::set( Changelog::OPTION, '0.0.1' );
		Store::set( 'pxol_rule_tags', array( 'tags' => array() ) );
		Changelog::maybe_flag_update();
		$notice = Notices::all()[ Changelog::NOTICE ] ?? null;
		$this->assertNotNull( $notice );
		$this->assertSame( '0.0.1', $notice['context']['from'] );
		$this->assertSame( VERSION, $notice['context']['version'] );
		$this->assertSame( VERSION, Store::get( Changelog::OPTION ) );
		$this->assertNull( Store::get( 'pxol_rule_tags', null ), 'Data only 0.9.1 used is removed' );

		// Next page load: nothing new.
		Notices::remove( Changelog::NOTICE );
		Changelog::maybe_flag_update();
		$this->assertArrayNotHasKey( Changelog::NOTICE, Notices::all() );

		// Downgrade: no notice, version recorded.
		Store::set( Changelog::OPTION, '99.0.0' );
		Changelog::maybe_flag_update();
		$this->assertArrayNotHasKey( Changelog::NOTICE, Notices::all() );
		$this->assertSame( VERSION, Store::get( Changelog::OPTION ) );
	}

	/**
	 * Sites from before versions were recorded count as updated.
	 */
	public function test_update_from_unrecorded_version() {
		Settings::update( array() );
		delete_option( Changelog::OPTION );
		Changelog::on_activate(); // Reactivation keeps it unrecorded: settings already exist.
		$this->assertSame( '', (string) Store::get( Changelog::OPTION, '' ) );
		Changelog::maybe_flag_update();
		$this->assertSame( '', Notices::all()[ Changelog::NOTICE ]['context']['from'] );
	}

	/**
	 * The notice lists the new release, highlighted items first, links to
	 * the changelog card and counts towards the menu bubble.
	 */
	public function test_notice_and_card() {
		$this->sample_readme();
		wp_set_current_user( self::factory()->user->create( array( 'role' => 'administrator' ) ) );
		Store::set( Changelog::OPTION, '0.0.1' );
		Changelog::maybe_flag_update();
		$this->assertSame( 1, Admin::attention_count() );

		ob_start();
		View::problems();
		$html = (string) ob_get_clean();
		$this->assertStringContainsString( 'Origin Lock was updated to version ' . VERSION, $html );
		$this->assertStringContainsString( 'Version 0.0.2', $html );
		$this->assertStringContainsString( 'Something you will notice.', $html );
		$this->assertStringNotContainsString( 'from the future', $html );
		$this->assertStringNotContainsString( 'First release', $html );
		$this->assertStringContainsString( '#pxol-changelog', $html );
		$this->assertStringContainsString( 'value="' . Changelog::NOTICE . '"', $html );
		$this->assertLessThan( strpos( $html, 'A small addition' ), strpos( $html, 'Something you will notice' ) );
		$this->assertStringContainsString( 'Affects you', $html );

		ob_start();
		View::changelog_card();
		$card = (string) ob_get_clean();
		$this->assertStringContainsString( 'id="pxol-changelog"', $card );
		$this->assertStringContainsString( 'Installed', $card );
		$this->assertStringNotContainsString( 'from the future', $card );
		$this->assertStringContainsString( 'First release', $card );
		$this->assertSame( 1, substr_count( $card, '<details class="pxol-release" open>' ) );
		$this->assertStringContainsString( '1 affects you', $card );
	}

	/**
	 * The menu icon is the SVG as a data URI.
	 */
	public function test_menu_icon() {
		$icon = Admin::menu_icon();
		$this->assertStringStartsWith( 'data:image/svg+xml;base64,', $icon );
		$svg = (string) base64_decode( substr( $icon, strlen( 'data:image/svg+xml;base64,' ) ) ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_decode -- Checking the icon.
		$this->assertStringContainsString( 'viewBox="0 0 24 24"', $svg );
		$this->assertStringContainsString( 'fill="#a7aaad"', $svg );
		$this->assertStringContainsString( 'M6.5 18H13v2H6.5', $svg );
	}
}
