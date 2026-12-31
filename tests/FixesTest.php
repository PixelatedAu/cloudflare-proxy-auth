<?php
/**
 * Tests for the fixes applied from the security checks.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock\Tests;

use Pixelated\OriginLock\Admin\FixPanel;
use Pixelated\OriginLock\Cloudflare\ApiClient;
use Pixelated\OriginLock\Cloudflare\FindingGuide;
use Pixelated\OriginLock\Cloudflare\Fixes;
use Pixelated\OriginLock\Cloudflare\SecurityChecks;
use Pixelated\OriginLock\Cloudflare\SecurityTxt;
use Pixelated\OriginLock\Errors\OriginLockException;
use Pixelated\OriginLock\KeyManager;
use Pixelated\OriginLock\Settings;
use Pixelated\OriginLock\Support\Store;

/**
 * Tests for Fixes, SecurityTxt, FindingGuide and FixPanel.
 */
class FixesTest extends TestCase {

	private const ZONE   = 'ffffffffffffffffffffffffffffffff';
	private const SAVED  = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
	private const TEMP   = 'tttttttttttttttttttttttttttttttttttttttt';
	private const REPORT = 'security@example.org';

	/**
	 * What the pretend Cloudflare holds.
	 *
	 * @var array<string, mixed>
	 */
	private array $cloud = array();

	/**
	 * Connect, sign in and start a pretend Cloudflare that remembers.
	 */
	public function set_up(): void {
		parent::set_up();
		wp_set_current_user( self::factory()->user->create( array( 'role' => 'administrator' ) ) );
		KeyManager::create_pending();
		KeyManager::promote_pending( 'test' );
		ApiClient::store_token( self::SAVED );
		Settings::update(
			array(
				'key_source'   => Settings::KEY_SOURCE_API,
				'cf_zone_id'   => self::ZONE,
				'cf_zone_name' => 'example.org',
			)
		);
		update_option( 'home', 'https://example.org' );
		update_option( 'siteurl', 'https://example.org' );
		$this->cloud = array(
			'always_use_https' => 'off',
			'min_tls_version'  => '1.0',
			'txt'              => null,
			'site'             => array( 200, array() ),
		);
		$this->mock_http( fn( $url, $args ) => $this->answer( $url, $args ) );
	}

	/**
	 * The pretend Cloudflare: only the temporary token may write.
	 *
	 * @param string $url  URL.
	 * @param array  $args Arguments.
	 */
	private function answer( string $url, array $args ): array {
		if ( ! str_contains( $url, 'api.cloudflare.com' ) ) {
			return self::response( $this->cloud['site'][0], '', $this->cloud['site'][1] );
		}
		$method = $args['method'];
		if ( 'GET' !== $method && 'Bearer ' . self::TEMP !== $args['headers']['Authorization'] ) {
			return self::cf_error( 403, 10000, 'Authentication error' );
		}
		if ( str_ends_with( $url, '/securitytxt' ) ) {
			if ( 'PUT' === $method ) {
				$this->cloud['txt'] = json_decode( $args['body'], true );
			} elseif ( 'DELETE' === $method ) {
				$this->cloud['txt'] = null;
			}
			return self::cf_ok( $this->cloud['txt'] );
		}
		if ( preg_match( '#/settings/(always_use_https|min_tls_version)$#', $url, $m ) ) {
			if ( 'PATCH' === $method ) {
				$this->cloud[ $m[1] ] = json_decode( $args['body'], true )['value'];
			}
			return self::cf_ok(
				array(
					'id'       => $m[1],
					'value'    => $this->cloud[ $m[1] ],
					'editable' => $this->cloud['editable'] ?? true,
				)
			);
		}
		if ( str_ends_with( $url, '/settings' ) ) {
			return self::cf_ok(
				array(
					array(
						'id'    => 'always_use_https',
						'value' => $this->cloud['always_use_https'],
					),
				)
			);
		}
		return self::cf_error( 404, 7003, 'nothing here' );
	}

	/**
	 * Requests that change something in Cloudflare.
	 */
	private function writes(): int {
		return count( array_filter( $this->requests, static fn( $r ) => ! in_array( $r['args']['method'], array( 'GET', 'HEAD' ), true ) ) );
	}

	/**
	 * The error code a call stops with, or ''.
	 *
	 * @param callable $call Call.
	 */
	private static function code( callable $call ): string {
		try {
			$call();
			return '';
		} catch ( OriginLockException $e ) {
			return $e->error_code();
		}
	}

	/**
	 * Answers for a security.txt file.
	 */
	private static function answers(): array {
		return array(
			'contact' => self::REPORT . "\nhttps://example.org/report%20it",
			'expires' => gmdate( 'Y-m-d', time() + 200 * DAY_IN_SECONDS ),
		);
	}

	/**
	 * Review, token, apply, check, undo.
	 */
	public function test_security_txt_from_nothing_and_back() {
		Fixes::propose( Fixes::SECURITY_TXT, self::answers() );
		$this->assertSame( 'fix_token_needed', self::code( static fn() => Fixes::apply( Fixes::SECURITY_TXT ) ) );
		$this->assertSame( 0, $this->writes() );

		Fixes::hold_token( Fixes::SECURITY_TXT, self::TEMP );
		$this->assertStringNotContainsString( self::TEMP, (string) wp_json_encode( Store::get( Fixes::TOKENS ) ) );
		$this->assertTrue( Fixes::apply( Fixes::SECURITY_TXT )['saved'] );
		$this->assertSame( array( 'mailto:' . self::REPORT, 'https://example.org/report%20it' ), $this->cloud['txt']['contact'] );
		$this->assertTrue( $this->cloud['txt']['enabled'] );

		$check = array_column( SecurityChecks::checks(), null, 'id' )['security-txt'];
		$this->assertSame( SecurityChecks::OK, $check['status'] );
		$this->assertStringNotContainsString( self::REPORT, (string) wp_json_encode( SecurityChecks::last() ), 'Contact details are not kept with the checks' );

		global $wpdb;
		$this->assertSame( '0', $wpdb->get_var( $wpdb->prepare( 'SELECT COUNT(*) FROM ' . \Pixelated\OriginLock\Logger::table() . ' WHERE CONCAT_WS( " ", message, context ) LIKE %s', '%' . $wpdb->esc_like( self::REPORT ) . '%' ) ), 'Nor in the log' ); // phpcs:ignore WordPress.DB

		Fixes::undo( Fixes::SECURITY_TXT );
		$this->assertNull( $this->cloud['txt'] );
		$this->assertNull( Fixes::fixed( Fixes::SECURITY_TXT ) );
	}

	/**
	 * Values saved earlier come back on undo, even when they were turned off.
	 */
	public function test_undo_restores_earlier_values() {
		$old                = array(
			'enabled' => false,
			'contact' => array( 'mailto:old@example.org' ),
			'expires' => '2020-01-01T00:00:00Z',
			'hiring'  => array( 'https://example.org/jobs' ),
		);
		$this->cloud['txt'] = $old;
		Fixes::propose( Fixes::SECURITY_TXT, self::answers() );
		Fixes::hold_token( Fixes::SECURITY_TXT, self::TEMP );
		Fixes::apply( Fixes::SECURITY_TXT );
		Fixes::undo( Fixes::SECURITY_TXT );
		$this->assertSame( SecurityTxt::normalise( $old ), SecurityTxt::normalise( $this->cloud['txt'] ) );
	}

	/**
	 * Never write over what someone changed meanwhile.
	 */
	public function test_changes_made_elsewhere_win() {
		$id = Fixes::MIN_TLS;
		Fixes::hold_token( $id, self::TEMP );
		Fixes::propose( $id );
		$this->cloud['min_tls_version'] = '1.1';
		$this->assertSame( 'fix_changed', self::code( static fn() => Fixes::apply( $id ) ) );
		$this->assertSame( 0, $this->writes() );

		Fixes::propose( $id );
		Fixes::apply( $id );
		$this->assertSame( '1.2', $this->cloud['min_tls_version'] );
		$this->cloud['min_tls_version'] = '1.3';
		$this->assertSame( 'fix_changed_since', self::code( static fn() => Fixes::undo( $id ) ) );
		$this->assertSame( '1.3', $this->cloud['min_tls_version'] );
		$this->assertSame( 'fix_not_needed', self::code( static fn() => Fixes::propose( $id ) ), 'Stricter already: never lower it' );
	}

	/**
	 * A plan that does not allow the change, and a token that is refused.
	 */
	public function test_refusals() {
		$this->cloud['editable'] = false;
		$this->assertSame( 'fix_not_editable', self::code( static fn() => Fixes::hold_token( Fixes::MIN_TLS, self::TEMP ) ) );
		$this->mock_http( static fn() => self::cf_error( 403, 10000, 'Authentication error' ) );
		$this->assertSame( 'fix_token_refused', self::code( static fn() => Fixes::hold_token( Fixes::MIN_TLS, self::TEMP ) ) );
		$this->assertSame( 'cf_token_invalid', self::code( static fn() => Fixes::hold_token( Fixes::MIN_TLS, str_repeat( 'a', 37 ) ) ), 'The Global API Key' );
		$this->assertSame( 0, Fixes::token_until() );
	}

	/**
	 * A token that can read but not write changes nothing and leaves no record.
	 */
	public function test_read_only_token_cannot_apply() {
		Fixes::hold_token( Fixes::MIN_TLS, str_repeat( 'r', 40 ) );
		Fixes::propose( Fixes::MIN_TLS );
		$this->assertSame( 'fix_token_refused', self::code( static fn() => Fixes::apply( Fixes::MIN_TLS ) ) );
		$this->assertNull( Fixes::fixed( Fixes::MIN_TLS ) );
	}

	/**
	 * Always Use HTTPS waits for a site that works over HTTPS.
	 */
	public function test_always_https_needs_a_working_site() {
		$id = Fixes::ALWAYS_HTTPS;
		foreach ( array( array( 302, array( 'location' => 'http://example.org/' ) ), array( 526, array() ) ) as $site ) {
			$this->cloud['site'] = $site;
			$this->assertSame( 'fix_https_not_ready', self::code( static fn() => Fixes::propose( $id ) ) );
		}
		$this->cloud['site'] = array( 200, array() );
		Fixes::hold_token( $id, self::TEMP );
		Fixes::propose( $id );
		$this->assertSame(
			array(
				'saved' => true,
				'live'  => false,
			),
			Fixes::apply( $id )
		);
		$this->assertSame( 'on', $this->cloud['always_use_https'] );
		update_option( 'home', 'http://example.org' );
		$this->cloud['always_use_https'] = 'off';
		$this->assertSame( 'fix_https_not_ready', self::code( static fn() => Fixes::propose( $id ) ) );
	}

	/**
	 * Temporary tokens belong to one person and one domain, for an hour.
	 */
	public function test_temporary_token_ends() {
		Fixes::hold_token( Fixes::MIN_TLS, self::TEMP );
		$this->assertEqualsWithDelta( time() + HOUR_IN_SECONDS, Fixes::token_until(), 2 );
		$me = get_current_user_id();
		wp_set_current_user( self::factory()->user->create( array( 'role' => 'administrator' ) ) );
		$this->assertSame( 0, Fixes::token_until(), 'Someone else' );
		wp_set_current_user( $me );
		Settings::update( array( 'cf_zone_id' => str_repeat( 'e', 32 ) ) );
		$this->assertSame( 0, Fixes::token_until(), 'Another domain' );
		Settings::update( array( 'cf_zone_id' => self::ZONE ) );

		$all                   = Store::get( Fixes::TOKENS );
		$all[ $me ]['expires'] = time() - 1;
		Store::set( Fixes::TOKENS, $all );
		$this->assertSame( 0, Fixes::token_until() );
		\Pixelated\OriginLock\Scheduler::expire_fix_tokens();
		$this->assertFalse( Store::get( Fixes::TOKENS ) );
		$this->assertContains( Fixes::TOKENS, Store::all_names() );
		$this->assertContains( Fixes::OPTION, Store::all_names() );
	}

	/**
	 * What people type for security.txt.
	 */
	public function test_security_txt_input() {
		$with   = static fn( array $change ) => SecurityTxt::from_input( $change + self::answers() );
		$values = $with(
			array(
				'contact'             => "mailto:a@example.org\n+61 2 5550 1234\n",
				'preferred_languages' => 'en-AU,de',
				'encryption'          => 'openpgp4fpr:5f2de5521c63a801ab59ccb603d49de44b29100f',
			)
		);
		$this->assertSame( array( 'mailto:a@example.org', 'tel:+61-2-5550-1234' ), $values['contact'] );
		$this->assertSame( 'en-AU, de', $values['preferred_languages'] );
		$bad = array(
			array( 'contact' => '' ),
			array( 'contact' => 'http://example.org' ),
			array( 'contact' => "a@example.org\njavascript:alert(1)" ),
			array( 'policy' => 'nope' ),
			array( 'expires' => gmdate( 'Y-m-d', time() - DAY_IN_SECONDS ) ),
			array( 'expires' => gmdate( 'Y-m-d', time() + 400 * DAY_IN_SECONDS ) ),
			array( 'expires' => '2027-02-31' ),
			array( 'preferred_languages' => 'English please' ),
			array( 'policy' => 'https://example.org/' . str_repeat( 'a', 2100 ) ),
		);
		foreach ( $bad as $change ) {
			$this->assertSame( 'fix_security_txt_invalid', self::code( static fn() => $with( $change ) ), (string) wp_json_encode( array_map( static fn( $v ) => substr( $v, 0, 60 ), $change ) ) );
		}
	}

	/**
	 * Reminder before and after the file expires.
	 */
	public function test_expiry_reminder() {
		$status = static fn( bool $on, int $days ) => SecurityTxt::check(
			array(
				'on'      => $on,
				'expires' => gmdate( 'Y-m-d\TH:i:s\Z', time() + $days * DAY_IN_SECONDS ),
			)
		)['status'];
		$this->assertSame( SecurityChecks::OPTIONAL, $status( false, 100 ) );
		$this->assertSame( SecurityChecks::OK, $status( true, 100 ) );
		$this->assertSame( SecurityChecks::LOOK, $status( true, 20 ) );
		$this->assertSame( SecurityChecks::LOOK, $status( true, -1 ) );
	}

	/**
	 * Cloudflare lists a finding for days after its fix.
	 */
	public function test_finding_after_a_fix() {
		$data = array(
			'time'     => time(),
			'insights' => array(
				array(
					'class'    => 'min_tls_version_old',
					'severity' => 'moderate',
				),
				array(
					'class'    => 'managed_rules_not_deployed',
					'severity' => 'moderate',
				),
				array(
					'class'    => 'never_heard_of',
					'severity' => 'moderate',
				),
				array(
					'class'    => 'never_heard_of_either',
					'severity' => 'critical',
				),
			),
		);
		$get  = static fn() => array_column( SecurityChecks::checks( $data, array() ), null, 'id' );
		$this->assertSame( SecurityChecks::OPTIONAL, $get()['cf-min_tls_version_old']['status'] );
		$this->assertSame( Fixes::MIN_TLS, $get()['cf-min_tls_version_old']['fix'] );
		$this->assertTrue( $get()['cf-managed_rules_not_deployed']['may_cost'] );
		$this->assertSame( '', $get()['cf-managed_rules_not_deployed']['fix'], 'Never a button for something that may cost money' );
		$this->assertSame( SecurityChecks::SUGGESTED, $get()['cf-never_heard_of']['status'] );
		$this->assertSame( SecurityChecks::LOOK, $get()['cf-never_heard_of_either']['status'] );

		Fixes::hold_token( Fixes::MIN_TLS, self::TEMP );
		Fixes::propose( Fixes::MIN_TLS );
		Fixes::apply( Fixes::MIN_TLS );
		$this->assertSame( SecurityChecks::OK, $get()['cf-min_tls_version_old']['status'] );
		$kept = Store::get( Fixes::OPTION );

		$kept['items'][ Fixes::MIN_TLS ]['time'] = time() - 9 * DAY_IN_SECONDS;
		Store::set( Fixes::OPTION, $kept );
		$this->assertSame( SecurityChecks::OPTIONAL, $get()['cf-min_tls_version_old']['status'], 'Still listed after a new scan: not fixed' );
	}

	/**
	 * Every guide a check can point at exists and has steps.
	 */
	public function test_guides() {
		$ids = array( 'security-txt', 'always-https', 'min-tls', 'hsts', 'cf-manage_bot_fight_mode', 'cf-dangling_a_record', 'cf-unproxied_a_record', 'cf-dmarc_record_missing', 'cf-spf_record_missing', 'cf-managed_rules_not_deployed', 'cf-users_without_mfa' );
		foreach ( $ids as $id ) {
			$guide = FindingGuide::get( FindingGuide::key( $id ) );
			$this->assertNotNull( $guide, $id );
			$this->assertNotEmpty( $guide['steps'], $id );
		}
		$this->assertSame( '', FindingGuide::key( 'cf-spf_record_too_many_lookups' ), 'Adding a record is the wrong help here' );
		$this->assertNull( FindingGuide::get( '' ) );
	}

	/**
	 * The page: answers, preview, Apply only with a token; escaped.
	 */
	public function test_page() {
		$html = static function (): string {
			ob_start();
			FixPanel::render( Fixes::SECURITY_TXT );
			return (string) ob_get_clean();
		};
		$this->assertStringContainsString( 'pxol_txt[contact]', $html() );
		$this->assertStringNotContainsString( (string) get_option( 'admin_email' ), $html() );
		set_transient( FixPanel::draft_key(), array( 'contact' => '"</textarea><script>' ), 60 );
		$this->assertStringNotContainsString( '<script>', $html() );
		Fixes::propose( Fixes::SECURITY_TXT, self::answers() );
		$this->assertStringNotContainsString( 'pxol_fix_apply', $html() );
		$this->assertStringContainsString( 'pxol_fix_token', $html() );
		Fixes::hold_token( Fixes::SECURITY_TXT, self::TEMP );
		$this->assertStringContainsString( 'pxol_fix_apply', $html() );
		$this->assertStringNotContainsString( self::TEMP, $html() );
	}
}
