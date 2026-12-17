<?php
/**
 * How often the key is changed automatically.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock\Tests;

use Pixelated\OriginLock\Admin\Actions;
use Pixelated\OriginLock\Cloudflare\ApiClient;
use Pixelated\OriginLock\Errors\OriginLockException;
use Pixelated\OriginLock\KeyManager;
use Pixelated\OriginLock\Notices;
use Pixelated\OriginLock\Scheduler;
use Pixelated\OriginLock\Settings;
use Pixelated\OriginLock\Support\Store;

/**
 * Rotation interval setting and scheduling.
 */
class RotationIntervalTest extends TestCase {

	/**
	 * Automatic key with a working (mocked) Cloudflare API.
	 *
	 * @param bool $cloudflare_works Whether the API accepts the update.
	 */
	private function automatic_key( bool $cloudflare_works = true ): void {
		KeyManager::create_pending();
		KeyManager::promote_pending( 'test' );
		ApiClient::store_token( str_repeat( 'a', 40 ) );
		Settings::update(
			array(
				'key_source'   => Settings::KEY_SOURCE_API,
				'cf_zone_id'   => str_repeat( 'f', 32 ),
				'cf_zone_name' => 'example.org',
			)
		);
		$this->mock_http(
			static function ( $url, $args ) use ( $cloudflare_works ) {
				unset( $url );
				if ( ! $cloudflare_works ) {
					return new \WP_Error( 'http_request_failed', 'cURL error 28: Operation timed out' );
				}
				if ( 'GET' === $args['method'] ) {
					return self::cf_ok(
						array(
							'id'    => 'rs1',
							'rules' => array(
								array(
									'id'  => 'r1',
									'ref' => 'pxol_origin_auth',
								),
							),
						)
					);
				}
				return self::cf_ok( array( 'id' => 'rs1' ) );
			}
		);
	}

	/**
	 * Pretend the key was last changed some time ago.
	 *
	 * @param int $seconds How long ago.
	 */
	private function last_rotated( int $seconds ): void {
		$state               = KeyManager::state();
		$state['rotated_at'] = time() - $seconds;
		Store::set( KeyManager::OPTION, $state, true );
	}

	/**
	 * Defaults, limits and labels.
	 */
	public function test_setting() {
		$this->assertSame( 1, Settings::get( 'rotate_every' ) );
		$this->assertSame( Settings::UNIT_DAYS, Settings::get( 'rotate_unit' ) );
		$this->assertSame( DAY_IN_SECONDS, Settings::rotation_seconds() );
		$this->assertSame( 'every day', Settings::rotation_label() );

		$this->assertTrue( Settings::rotation_valid( 1, Settings::UNIT_HOURS ) );
		$this->assertTrue( Settings::rotation_valid( 2160, Settings::UNIT_HOURS ) );
		$this->assertTrue( Settings::rotation_valid( 90, Settings::UNIT_DAYS ) );
		$this->assertTrue( Settings::rotation_valid( 12, Settings::UNIT_WEEKS ) );
		$this->assertFalse( Settings::rotation_valid( 0, Settings::UNIT_DAYS ) );
		$this->assertFalse( Settings::rotation_valid( 91, Settings::UNIT_DAYS ) );
		$this->assertFalse( Settings::rotation_valid( 13, Settings::UNIT_WEEKS ) );
		$this->assertFalse( Settings::rotation_valid( 5, 'minutes' ) );

		Settings::update(
			array(
				'rotate_every' => 6,
				'rotate_unit'  => Settings::UNIT_HOURS,
			)
		);
		$this->assertSame( 6 * HOUR_IN_SECONDS, Settings::rotation_seconds() );
		$this->assertSame( 'every 6 hours', Settings::rotation_label() );

		// An invalid pair falls back to the default rather than being stored.
		Settings::update(
			array(
				'rotate_every' => 500,
				'rotate_unit'  => Settings::UNIT_WEEKS,
			)
		);
		$this->assertSame( 'every day', Settings::rotation_label() );
	}

	/**
	 * The scheduled rotation follows the interval.
	 */
	public function test_rotates_at_the_chosen_interval() {
		$this->automatic_key();

		// Default (every day): not yet after 2 hours.
		$this->last_rotated( 2 * HOUR_IN_SECONDS );
		$key = KeyManager::active();
		Scheduler::rotate_key();
		$this->assertSame( $key, KeyManager::active() );

		// Every hour: due after an hour (allowing an early run of the hourly task).
		Settings::update(
			array(
				'rotate_every' => 1,
				'rotate_unit'  => Settings::UNIT_HOURS,
			)
		);
		Scheduler::rotate_key();
		$this->assertNotSame( $key, KeyManager::active() );

		$key = KeyManager::active();
		$this->last_rotated( HOUR_IN_SECONDS - 2 * MINUTE_IN_SECONDS );
		Scheduler::rotate_key();
		$this->assertNotSame( $key, KeyManager::active() );

		// Every 2 weeks: not after 13 days, yes after 14.
		Settings::update(
			array(
				'rotate_every' => 2,
				'rotate_unit'  => Settings::UNIT_WEEKS,
			)
		);
		$key = KeyManager::active();
		$this->last_rotated( 13 * DAY_IN_SECONDS );
		Scheduler::rotate_key();
		$this->assertSame( $key, KeyManager::active() );
		$this->last_rotated( 14 * DAY_IN_SECONDS );
		Scheduler::rotate_key();
		$this->assertNotSame( $key, KeyManager::active() );

		// Turned off: never.
		Settings::update( array( 'rotate_daily' => false ) );
		$key = KeyManager::active();
		$this->last_rotated( 30 * DAY_IN_SECONDS );
		Scheduler::rotate_key();
		$this->assertSame( $key, KeyManager::active() );
	}

	/**
	 * The "rotation has been failing" notice waits until rotation is a day overdue.
	 */
	public function test_failing_notice_follows_the_interval() {
		$this->automatic_key( false );
		Settings::update(
			array(
				'rotate_every' => 6,
				'rotate_unit'  => Settings::UNIT_HOURS,
			)
		);
		$this->last_rotated( 7 * HOUR_IN_SECONDS );
		try {
			Scheduler::rotate_key();
		} catch ( OriginLockException $e ) {
			unset( $e );
		}
		$this->assertArrayHasKey( 'cf_rule_sync_failed', Notices::all() );
		$this->assertArrayNotHasKey( 'rotation_failing', Notices::all() );

		$this->last_rotated( 31 * HOUR_IN_SECONDS );
		try {
			Scheduler::rotate_key();
		} catch ( OriginLockException $e ) {
			unset( $e );
		}
		$this->assertArrayHasKey( 'rotation_failing', Notices::all() );
	}

	/**
	 * Saving checks the number and the total.
	 */
	public function test_saving_validates_the_interval() {
		wp_set_current_user( self::factory()->user->create( array( 'role' => 'administrator' ) ) );
		$save = new \ReflectionMethod( Actions::class, 'save_settings' );
		$save->setAccessible( true );
		$try = static function ( string $every, string $unit ) use ( $save ): string {
			$_POST['pxol_fields'] = 'rotate_daily,rotate_every,rotate_unit';
			$_POST['pxol']        = array(
				'rotate_daily' => '1',
				'rotate_every' => $every,
				'rotate_unit'  => $unit,
			);
			try {
				$save->invoke( null );
				return 'saved';
			} catch ( OriginLockException $e ) {
				return $e->error_code();
			} finally {
				unset( $_POST['pxol'], $_POST['pxol_fields'] );
			}
		};

		foreach ( array( array( '0', 'days' ), array( '1.5', 'days' ), array( 'abc', 'days' ), array( '-3', 'hours' ), array( '91', 'days' ), array( '13', 'weeks' ), array( '30', 'minutes' ) ) as list( $every, $unit ) ) {
			$this->assertSame( 'rotation_interval_invalid', $try( $every, $unit ), $every . ' ' . $unit );
		}
		$this->assertSame( 'every day', Settings::rotation_label() );

		$this->assertSame( 'saved', $try( ' 12 ', 'hours' ) );
		$this->assertSame( 12, Settings::get( 'rotate_every' ) );
		$this->assertSame( 'every 12 hours', Settings::rotation_label() );
	}
}
