<?php
/**
 * Settings import/export, the Latest table and the Access roles list.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock\Tests;

use Pixelated\OriginLock\Abilities;
use Pixelated\OriginLock\Access;
use Pixelated\OriginLock\Admin\Actions;
use Pixelated\OriginLock\Admin\LatestTable;
use Pixelated\OriginLock\Errors\OriginLockException;
use Pixelated\OriginLock\KeyManager;
use Pixelated\OriginLock\Settings;
use Pixelated\OriginLock\Transfer;

/**
 * Import/export and related 0.8.9 changes.
 */
class TransferTest extends TestCase {

	/**
	 * Call a private action.
	 *
	 * @param string $method Method.
	 * @return mixed
	 */
	private function action( string $method ) {
		$call = new \ReflectionMethod( Actions::class, $method );
		$call->setAccessible( true );
		return $call->invoke( null );
	}

	/**
	 * Parse a file and return the error code it was rejected with.
	 *
	 * @param mixed $data File contents (encoded as JSON unless a string).
	 */
	private function rejection( $data ): string {
		try {
			Transfer::parse( is_string( $data ) ? $data : (string) wp_json_encode( $data ) );
		} catch ( OriginLockException $e ) {
			return $e->error_code();
		}
		return '';
	}

	/**
	 * The export never holds security settings, keys or the mode, and
	 * reads back as valid.
	 */
	public function test_export_leaves_out_security_settings() {
		$admin = self::factory()->user->create(
			array(
				'role'       => 'administrator',
				'user_email' => 'Owner@Example.com',
			)
		);
		Settings::update(
			array(
				'mode'          => Settings::MODE_ENFORCE,
				'header_name'   => 'X-Site-Pass',
				'server_ips'    => array( '203.0.113.5' ),
				'cf_zone_id'    => str_repeat( 'a', 32 ),
				'cf_account_id' => str_repeat( 'b', 32 ),
				'cf_zone_name'  => 'zone.example.net',
				'access_users'  => array( $admin ),
				'log_level'     => 'warning',
			)
		);
		KeyManager::create_pending();
		$json = Transfer::export_json();

		foreach ( array( 'enforce', 'mode', '203.0.113.5', str_repeat( 'a', 32 ), str_repeat( 'b', 32 ), 'zone.example.net', 'token', 'paused', 'server_ips', 'peer_var' ) as $secret ) {
			$this->assertStringNotContainsString( $secret, $json );
		}
		$pending = KeyManager::state()['pending'] ?? '';
		if ( is_string( $pending ) && '' !== $pending ) {
			$this->assertStringNotContainsString( $pending, $json );
		}
		$this->assertStringContainsString( 'owner@example.com', $json );

		$groups = Transfer::parse( $json );
		$this->assertSame( array( 'method', 'key', 'access', 'alerts', 'logging', 'deactivation' ), array_keys( $groups ) );
		$this->assertSame( 'X-Site-Pass', $groups['key']['header_name'] );
		$this->assertSame( 'warning', $groups['logging']['log_level'] );
	}

	/**
	 * Anything not exported, a protection mode most of all, rejects the whole file.
	 */
	public function test_unknown_or_security_keys_reject_the_file() {
		$good = Transfer::export();
		$this->assertSame( '', $this->rejection( $good ) );

		$cases = array(
			'mode at the top'        => array( 'mode' => 'enforce' ),
			'mode in a group'        => array( 'settings' => array( 'method' => array( 'mode' => 'enforce' ) ) ),
			'token'                  => array( 'settings' => array( 'key' => array( 'token' => 'abc' ) ) ),
			'secret key'             => array( 'settings' => array( 'key' => array( 'key' => 'abc' ) ) ),
			'server addresses'       => array( 'settings' => array( 'server' => array( 'server_ips' => array( '1.2.3.4' ) ) ) ),
			'zone'                   => array( 'settings' => array( 'key' => array( 'cf_zone_id' => str_repeat( 'a', 32 ) ) ) ),
			'unknown group'          => array( 'settings' => array( 'paused' => array( 'paused_until' => 1 ) ) ),
			'wrong type'             => array( 'settings' => array( 'alerts' => array( 'email_alerts' => 1 ) ) ),
			'bad value'              => array( 'settings' => array( 'method' => array( 'layer' => 'nginx' ) ) ),
			'bad header'             => array( 'settings' => array( 'key' => array( 'header_name' => 'CF-Connecting-IP' ) ) ),
			'rotation under an hour' => array(
				'settings' => array(
					'key' => array(
						'rotate_every' => 0,
						'rotate_unit'  => 'hours',
					),
				),
			),
			'not an email'           => array( 'settings' => array( 'access' => array( 'users' => array( 'admin' ) ) ) ),
			'user IDs instead'       => array( 'settings' => array( 'access' => array( 'users' => array( 1 ) ) ) ),
			'other plugin'           => array( 'plugin' => 'something-else' ),
			'newer format'           => array( 'format' => 2 ),
		);
		foreach ( $cases as $name => $change ) {
			$this->assertSame( 'import_invalid', $this->rejection( array_replace_recursive( $good, $change ) ), $name );
		}
		$no_unit = $good;
		unset( $no_unit['settings']['key']['rotate_unit'] );
		$this->assertSame( 'import_invalid', $this->rejection( $no_unit ), 'rotation without a unit' );
		$this->assertSame( 'import_invalid', $this->rejection( '' ) );
		$this->assertSame( 'import_invalid', $this->rejection( 'not json' ) );
		$this->assertSame( 'import_invalid', $this->rejection( '[1,2]' ) );
		$this->assertSame( 'import_invalid', $this->rejection( str_repeat( ' ', 10 ) . '{"plugin":"' . str_repeat( 'x', Transfer::MAX_BYTES ) . '"}' ) );

		$only = array(
			'plugin'   => Transfer::PLUGIN,
			'format'   => Transfer::FORMAT,
			'settings' => array( 'logging' => array( 'log_retention_days' => 90 ) ),
		);
		$this->assertSame( array( 'logging' => array( 'log_retention_days' => 90 ) ), Transfer::parse( (string) wp_json_encode( $only ) ) );
	}

	/**
	 * Review lists every group with what changes; nothing is applied
	 * unless ticked, and applying never touches the mode.
	 */
	public function test_review_and_apply_chosen_groups() {
		wp_set_current_user( self::factory()->user->create( array( 'role' => 'administrator' ) ) );
		$file                                     = Transfer::export();
		$file['settings']['logging']['log_level'] = 'debug';
		$file['settings']['deactivation']['on_deactivate'] = Settings::ON_DEACTIVATE_KEEP;
		$file['settings']['alerts']['email_alerts']        = false;
		$groups = Transfer::parse( (string) wp_json_encode( $file ) );

		$review = Transfer::review( $groups );
		$this->assertTrue( $review['logging']['changed'] );
		$this->assertFalse( $review['method']['changed'] );
		$this->assertFalse( $review['access']['changed'] );

		Transfer::hold( $groups, array( 'site' => 'https://other.test/' ) );
		$this->assertNotNull( Transfer::held() );

		// Nothing ticked: refused, nothing changed.
		try {
			$this->action( 'import_apply' );
			$this->fail( 'Importing with nothing ticked should be refused.' );
		} catch ( OriginLockException $e ) {
			$this->assertSame( 'import_nothing_chosen', $e->error_code() );
		}
		$this->assertSame( 'info', Settings::get( 'log_level' ) );

		$_POST['pxol_import_groups'] = array( 'logging', 'deactivation' );
		try {
			$this->action( 'import_apply' );
		} finally {
			unset( $_POST['pxol_import_groups'] );
		}
		$this->assertSame( 'debug', Settings::get( 'log_level' ) );
		$this->assertSame( Settings::ON_DEACTIVATE_KEEP, Settings::get( 'on_deactivate' ) );
		$this->assertTrue( Settings::get( 'email_alerts' ), 'Unticked groups stay as they are.' );
		$this->assertSame( Settings::MODE_OFF, Settings::get( 'mode' ) );
		$this->assertNull( Transfer::held(), 'The file is forgotten once imported.' );

		try {
			$this->action( 'import_apply' );
			$this->fail( 'A second import without a file should be refused.' );
		} catch ( OriginLockException $e ) {
			$this->assertSame( 'import_expired', $e->error_code() );
		}
	}

	/**
	 * Access matches administrators by email and admin-level roles only;
	 * the person importing is added when the list would shut them out;
	 * no match at all means the group cannot be used.
	 */
	public function test_access_matching() {
		add_role( 'site_owner', 'Site owner', array( 'manage_options' => true ) );
		$me    = self::factory()->user->create( array( 'role' => 'administrator' ) );
		$other = self::factory()->user->create(
			array(
				'role'       => 'administrator',
				'user_email' => 'other@example.com',
			)
		);
		self::factory()->user->create(
			array(
				'role'       => 'editor',
				'user_email' => 'editor@example.com',
			)
		);
		wp_set_current_user( $me );

		$review = Transfer::review(
			array(
				'access' => array(
					'roles' => array( 'site_owner', 'editor', 'missing_role' ),
					'users' => array( 'other@example.com', 'editor@example.com', 'nobody@example.com' ),
				),
			)
		)['access'];
		$this->assertTrue( $review['available'] );
		$this->assertSame( array( 'site_owner' ), $review['changes']['access_roles'] );
		$this->assertSame( array( $other, $me ), $review['changes']['access_users'], 'The person importing is added.' );
		$notes = implode( ' ', $review['notes'] );
		$this->assertStringContainsString( 'editor@example.com', $notes );
		$this->assertStringContainsString( 'missing_role', $notes );
		$this->assertStringContainsString( 'You are not in the imported list', $notes );

		$none = Transfer::review(
			array(
				'access' => array(
					'roles' => array( 'editor' ),
					'users' => array( 'nobody@example.com' ),
				),
			)
		)['access'];
		$this->assertFalse( $none['available'] );

		// Not usable: ticking it imports nothing.
		Transfer::hold(
			array(
				'access' => array(
					'roles' => array( 'editor' ),
					'users' => array(),
				),
			),
			array()
		);
		$_POST['pxol_import_groups'] = array( 'access' );
		try {
			$this->action( 'import_apply' );
			$this->fail( 'An Access group with no match should not be imported.' );
		} catch ( OriginLockException $e ) {
			$this->assertSame( 'import_nothing_chosen', $e->error_code() );
		} finally {
			unset( $_POST['pxol_import_groups'] );
		}

		$empty = Transfer::review(
			array(
				'access' => array(
					'roles' => array(),
					'users' => array(),
				),
			)
		)['access'];
		$this->assertTrue( $empty['available'], 'An empty list (all administrators) can be imported.' );
		remove_role( 'site_owner' );
	}

	/**
	 * An imported file waits per person.
	 */
	public function test_held_file_is_per_user() {
		wp_set_current_user( self::factory()->user->create( array( 'role' => 'administrator' ) ) );
		Transfer::hold( array( 'alerts' => array( 'email_alerts' => false ) ), array() );
		wp_set_current_user( self::factory()->user->create( array( 'role' => 'administrator' ) ) );
		$this->assertNull( Transfer::held() );
	}

	/**
	 * The export ability is read-only and returns the same file.
	 */
	public function test_export_ability() {
		if ( ! function_exists( 'wp_get_ability' ) ) {
			$this->markTestSkipped( 'No Abilities API.' );
		}
		wp_set_current_user( self::factory()->user->create( array( 'role' => 'administrator' ) ) );
		$ability = wp_get_ability( Abilities::EXPORT );
		$this->assertNotNull( $ability );
		$this->assertTrue( $ability->get_meta_item( 'annotations' )['readonly'] );
		$result = $ability->execute();
		$this->assertSame( Transfer::PLUGIN, $result['plugin'] );
		$this->assertArrayNotHasKey( 'mode', $result['settings']['method'] );
	}

	/**
	 * Only administrator-level roles are offered for Access.
	 */
	public function test_admin_roles() {
		add_role( 'site_owner', 'Site owner', array( 'manage_options' => true ) );
		$roles = Access::admin_roles();
		$this->assertArrayHasKey( 'administrator', $roles );
		$this->assertArrayHasKey( 'site_owner', $roles );
		$this->assertArrayNotHasKey( 'editor', $roles );
		remove_role( 'site_owner' );
	}

	/**
	 * Latest pager: first two, around the current page, last two, gaps as null.
	 */
	public function test_latest_pages() {
		$this->assertSame( array( 1 ), LatestTable::pages( 1, 1 ) );
		$this->assertSame( array( 1, 2, 3, 4 ), LatestTable::pages( 2, 4 ) );
		$this->assertSame( array( 1, 2, null, 15, 16 ), LatestTable::pages( 1, 16 ) );
		$this->assertSame( array( 1, 2, 3, 4, 5, null, 15, 16 ), LatestTable::pages( 4, 16 ) );
		$this->assertSame( array( 1, 2, null, 7, 8, 9, null, 15, 16 ), LatestTable::pages( 8, 16 ) );
	}

	/**
	 * Ray ID™ values are shortened on small screens with CSS only.
	 */
	public function test_latest_ray_html() {
		$html = LatestTable::ray_html( 'a6d137825fbd28a2' );
		$this->assertStringContainsString( '<span class="pxol-ray-full">a6d137825fbd28a2</span>', $html );
		$this->assertStringContainsString( '<span class="pxol-ray-short" aria-hidden="true">a6…a2</span>', $html );
	}
}
