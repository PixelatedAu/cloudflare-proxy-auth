<?php
/**
 * Cloudflare security checks: reading, statuses, hiding, display.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock\Tests;

use Pixelated\OriginLock\Abilities;
use Pixelated\OriginLock\Admin\Admin;
use Pixelated\OriginLock\Cloudflare\Activity;
use Pixelated\OriginLock\Cloudflare\ApiClient;
use Pixelated\OriginLock\Cloudflare\SecurityChecks;
use Pixelated\OriginLock\KeyManager;
use Pixelated\OriginLock\Scheduler;
use Pixelated\OriginLock\Settings;

/**
 * Tests for SecurityChecks.
 */
class SecurityChecksTest extends TestCase {

	private const ZONE = 'ffffffffffffffffffffffffffffffff';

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
	 * Answer the three reads.
	 *
	 * @param array|null $insights Insights answer (null: no permission).
	 * @param array|null $settings Settings answer (null: no permission).
	 * @param array|null $rules    Ruleset answer (null: no permission; 'absent' key: 404).
	 */
	private function mock_cloudflare( ?array $insights, ?array $settings, ?array $rules ): void {
		$denied = self::cf_error( 403, 10000, 'Authentication error' );
		$this->mock_http(
			static function ( $url ) use ( $insights, $settings, $rules, $denied ) {
				if ( str_contains( $url, '/security-center/insights' ) ) {
					return null === $insights ? $denied : self::cf_ok( array( 'issues' => $insights ) );
				}
				if ( str_contains( $url, '/http_request_firewall_custom/' ) ) {
					if ( null === $rules ) {
						return $denied;
					}
					return isset( $rules['absent'] ) ? self::cf_error( 404, 10003, 'not found' ) : self::cf_ok( $rules );
				}
				if ( str_ends_with( $url, '/settings' ) ) {
					return null === $settings ? $denied : self::cf_ok( $settings );
				}
				return self::cf_error( 404, 7003, 'unexpected ' . $url );
			}
		);
	}

	/**
	 * Zone settings as Cloudflare lists them.
	 *
	 * @param string $https On or off.
	 * @param string $tls   Minimum TLS version.
	 * @param bool   $hsts  HSTS on.
	 */
	private static function settings( string $https, string $tls, bool $hsts ): array {
		return array(
			array(
				'id'    => 'always_use_https',
				'value' => $https,
			),
			array(
				'id'    => 'min_tls_version',
				'value' => $tls,
			),
			array(
				'id'    => 'security_header',
				'value' => array( 'strict_transport_security' => array( 'enabled' => $hsts ) ),
			),
			array(
				'id'    => 'ssl',
				'value' => 'strict',
			),
		);
	}

	/**
	 * How many shown checks need a look.
	 */
	private static function looks(): int {
		return count( array_filter( SecurityChecks::checks(), static fn( $c ) => SecurityChecks::LOOK === $c['status'] && ! $c['hidden'] ) );
	}

	/**
	 * Statuses by id.
	 *
	 * @param array $checks Checks.
	 * @return array<string, string>
	 */
	private static function statuses( array $checks ): array {
		return array_column( $checks, 'status', 'id' );
	}

	/**
	 * Settings, rules and findings become checks; rule expressions are not kept.
	 */
	public function test_checks_from_cloudflare() {
		$this->connect();
		$this->mock_cloudflare(
			array(
				array(
					'issue_class'  => 'spf_record_missing',
					'severity'     => 'Moderate',
					'resolve_text' => 'Add an SPF record.',
				),
				array(
					'issue_class'  => 'always_use_https_not_enabled',
					'severity'     => 'Moderate',
					'resolve_text' => 'Turn it on.',
				),
				array(
					'issue_class'  => 'some_new_finding',
					'severity'     => 'Low',
					'resolve_text' => 'Do this first. Then that.',
				),
			),
			self::settings( 'off', '1.0', true ),
			array(
				'rules' => array(
					array(
						'expression' => '(http.request.uri.path eq "/wp-login.php") and ip.src ne 192.0.2.1',
						'enabled'    => true,
					),
				),
			)
		);

		$result   = SecurityChecks::refresh();
		$statuses = self::statuses( SecurityChecks::checks() );

		$this->assertSame( SecurityChecks::LOOK, $statuses['always-https'] );
		$this->assertSame( SecurityChecks::OPTIONAL, $statuses['min-tls'] );
		$this->assertSame( SecurityChecks::OK, $statuses['hsts'] );
		$this->assertSame( SecurityChecks::OK, $statuses['wp-login-rule'] );
		$this->assertSame( SecurityChecks::LOOK, $statuses['cf-spf_record_missing'] );
		$this->assertSame( SecurityChecks::OPTIONAL, $statuses['cf-some_new_finding'] );
		$this->assertArrayNotHasKey( 'cf-always_use_https_not_enabled', $statuses, 'Covered by our own check' );
		$this->assertStringNotContainsString( '192.0.2.1', (string) wp_json_encode( $result ) );

		$new = array_values( array_filter( SecurityChecks::checks(), static fn( $c ) => 'cf-some_new_finding' === $c['id'] ) )[0];
		$this->assertSame( 'Do this first.', $new['meaning'] );
		$this->assertSame( SecurityChecks::LOOK, SecurityChecks::checks()[0]['status'], 'Needs-a-look first' );
		$this->assertSame( 2, self::looks() );
	}

	/**
	 * A missing permission is "Not checked", never counted; no custom rules means the login check is optional.
	 */
	public function test_missing_permissions() {
		$this->connect();
		$this->mock_cloudflare( null, null, array( 'absent' => true ) );

		SecurityChecks::refresh();
		$checks   = SecurityChecks::checks();
		$statuses = self::statuses( $checks );

		$this->assertSame( SecurityChecks::NOT_CHECKED, $statuses['not-checked-insights'] );
		$this->assertSame( SecurityChecks::NOT_CHECKED, $statuses['not-checked-settings'] );
		$this->assertArrayNotHasKey( 'not-checked-rules', $statuses );
		$this->assertSame( SecurityChecks::OPTIONAL, $statuses['wp-login-rule'] );
		$this->assertSame( 0, self::looks() );
		$insights = array_values( array_filter( $checks, static fn( $c ) => 'not-checked-insights' === $c['id'] ) )[0];
		$this->assertStringContainsString( 'App Security > Zone Security Center Insights > Read', $insights['meaning'] );
	}

	/**
	 * Blocks on the admin or uploads in Cloudflare activity need a look.
	 */
	public function test_editor_blocks() {
		$data  = array(
			'time'    => time(),
			'zone_id' => self::ZONE,
		);
		$event = static fn( string $path, string $action ) => array(
			'path'   => $path,
			'action' => $action,
		);

		$checks = self::statuses( SecurityChecks::checks( $data, array( 'events' => array( $event( '/wp-admin/async-upload.php', 'block' ) ) ) ) );
		$this->assertSame( SecurityChecks::LOOK, $checks['editor-blocks'] );

		$checks = self::statuses( SecurityChecks::checks( $data, array( 'events' => array( $event( '/wp-login.php', 'block' ), $event( '/wp-admin/', 'log' ) ) ) ) );
		$this->assertSame( SecurityChecks::OK, $checks['editor-blocks'] );

		$this->assertArrayNotHasKey( 'editor-blocks', self::statuses( SecurityChecks::checks( $data, array() ) ) );
	}

	/**
	 * Checks can be hidden and shown again; they never add to the menu count.
	 */
	public function test_hide_and_show() {
		$this->connect();
		$this->mock_cloudflare( array(), self::settings( 'off', '1.2', true ), array( 'absent' => true ) );
		SecurityChecks::refresh();
		$this->assertSame( 1, self::looks() );
		$this->assertSame( 0, Admin::attention_count(), 'Checks are not counted in the menu: only the messages at the top are' );

		SecurityChecks::set_hidden( 'always-https', true );
		$this->assertSame( 0, self::looks() );
		$this->assertTrue( array_column( SecurityChecks::checks(), 'hidden', 'id' )['always-https'] );

		SecurityChecks::set_hidden( 'always-https', false );
		$this->assertSame( 1, self::looks() );
		$this->assertContains( SecurityChecks::HIDDEN_OPTION, \Pixelated\OriginLock\Support\Store::all_names() );
	}

	/**
	 * Suggestions about speed that cost extra are not security findings, even
	 * when an earlier version stored them.
	 */
	public function test_paid_speed_features_are_left_out() {
		$finding = static fn( $issue_class ) => array(
			'class'    => $issue_class,
			'severity' => 'moderate',
		);
		$ids     = array_column(
			SecurityChecks::checks(
				array(
					'time'     => time(),
					'insights' => array_map( $finding, array( 'argo_smart_routing_not_enabled', 'smart_routing_disabled', 'argo_not_enabled', 'cargo_check', 'security_txt_not_enabled' ) ),
				),
				array()
			),
			'id'
		);
		$this->assertSame( array( 'cf-cargo_check', 'cf-security_txt_not_enabled' ), array_values( array_filter( $ids, static fn( $id ) => str_starts_with( $id, 'cf-' ) ) ) );
	}

	/**
	 * Read once a day, forgotten with the token, and only when connected.
	 */
	public function test_schedule_and_forget() {
		SecurityChecks::scheduled_refresh();
		$this->assertSame( array(), $this->requests, 'Not connected: nothing asked' );

		$this->connect();
		$this->mock_cloudflare( array(), self::settings( 'on', '1.2', false ), array( 'absent' => true ) );
		Scheduler::tick();
		$asked = count( array_filter( $this->requests, static fn( $r ) => str_contains( $r['url'], '/security-center/insights' ) ) );
		$this->assertSame( 1, $asked );
		Scheduler::tick();
		$this->assertSame( 1, count( array_filter( $this->requests, static fn( $r ) => str_contains( $r['url'], '/security-center/insights' ) ) ), 'Once a day' );

		ApiClient::forget_token();
		$this->assertNull( SecurityChecks::last() );
	}

	/**
	 * The dashboard card and the ability show the checks.
	 */
	public function test_card_and_ability() {
		$this->connect();
		$this->mock_cloudflare( array(), self::settings( 'off', '1.2', true ), array( 'absent' => true ) );
		SecurityChecks::refresh();
		SecurityChecks::set_hidden( 'wp-login-rule', true );

		ob_start();
		\Pixelated\OriginLock\Admin\View::security_checks_card();
		$html = (string) ob_get_clean();
		$this->assertStringContainsString( 'Cloudflare® security checks', $html );
		$this->assertStringContainsString( 'Always Use HTTPS is off', $html );
		$this->assertStringContainsString( 'Hidden checks (1)', $html );

		if ( function_exists( 'wp_get_ability' ) ) {
			wp_set_current_user( self::factory()->user->create( array( 'role' => 'administrator' ) ) );
			$result = wp_get_ability( Abilities::GET_CHECKS )->execute();
			$this->assertSame( SecurityChecks::LOOK, array_column( $result['checks'], 'status', 'id' )['always-https'] );
			$this->assertTrue( array_column( $result['checks'], 'hidden', 'id' )['wp-login-rule'] );
			$this->assertTrue( wp_get_ability( Abilities::GET_CHECKS )->get_meta_item( 'annotations' )['readonly'] );
		}
	}

	/**
	 * Findings get plain words and links: Cloudflare's own fix link when it
	 * sent one, Security Insights (account level) otherwise; the TLS
	 * finding is skipped when our own check shows the same thing.
	 */
	public function test_findings_wording_and_links() {
		$this->connect();
		$this->mock_cloudflare(
			array(
				array(
					'issue_class'  => 'tls_version_old',
					'severity'     => 'Moderate',
					'resolve_text' => '',
				),
				array(
					'issue_class'  => 'tls_ecdsa_p256',
					'severity'     => 'Low',
					'resolve_link' => 'https://dash.cloudflare.com/abc/example.org/ssl-tls/edge-certificates',
				),
				array(
					'issue_class' => 'unproxied_a_record',
					'severity'    => 'Critical',
					'subject'     => 'old.example.org',
				),
				array(
					'issue_class' => 'unproxied_a_record',
					'severity'    => 'Critical',
					'subject'     => 'mail.example.org',
				),
				array(
					'issue_class'  => 'something_brand_new',
					'severity'     => 'Moderate',
					'resolve_link' => 'https://evil.example/phish',
				),
			),
			self::settings( 'on', '1.0', true ),
			array( 'absent' => true )
		);
		SecurityChecks::refresh();
		$checks = array_column( SecurityChecks::checks(), null, 'id' );

		$this->assertArrayNotHasKey( 'cf-tls_version_old', $checks, 'Covered by "Oldest TLS version allowed"' );
		$this->assertSame( 'About the certificate Cloudflare® shows visitors (ECDSA P-256)', $checks['cf-tls_ecdsa_p256']['title'] );
		$this->assertSame( 'https://dash.cloudflare.com/abc/example.org/ssl-tls/edge-certificates', $checks['cf-tls_ecdsa_p256']['url'] );
		$this->assertSame( 'See the Cloudflare® recommendation', $checks['cf-tls_ecdsa_p256']['url_label'] );
		$this->assertSame( 'A DNS record bypasses Cloudflare®', $checks['cf-unproxied_a_record']['title'] );
		$this->assertSame( \Pixelated\OriginLock\Cloudflare\DashboardLinks::DNS, $checks['cf-unproxied_a_record']['link'] );
		$this->assertStringContainsString( 'Found on: old.example.org.', $checks['cf-unproxied_a_record']['meaning'] );
		$this->assertSame( 1, count( array_filter( array_keys( $checks ), static fn( $id ) => 'cf-unproxied_a_record' === $id ) ), 'Once, not per hostname' );
		$this->assertSame( 'Something brand new', $checks['cf-something_brand_new']['title'] );
		$this->assertSame( SecurityChecks::INSIGHTS_URL, $checks['cf-something_brand_new']['url'], 'A link outside Cloudflare is not used' );
		$this->assertStringNotContainsString( 'Open Security in Cloudflare® for the details', (string) wp_json_encode( $checks ) );

		// Without the HTTPS settings, the TLS finding is shown in plain words.
		$data             = SecurityChecks::last();
		$data['settings'] = null;
		$checks           = array_column( SecurityChecks::checks( $data ), null, 'id' );
		$this->assertSame( 'Old TLS versions are allowed', $checks['cf-tls_version_old']['title'] );
		$this->assertSame( \Pixelated\OriginLock\Cloudflare\DashboardLinks::EDGE_CERTS, $checks['cf-tls_version_old']['link'] );
	}

	/**
	 * Cloudflare's fix links are kept only for Cloudflare's own sites.
	 */
	public function test_resolve_link() {
		$this->assertSame( 'https://dash.cloudflare.com/?to=/:account/:zone/dns', SecurityChecks::resolve_link( '/?to=/:account/:zone/dns' ) );
		$this->assertSame( 'https://dash.cloudflare.com/?to=/:account/:zone/dns', SecurityChecks::resolve_link( '/:account/:zone/dns' ) );
		$this->assertSame( 'https://developers.cloudflare.com/dns/', SecurityChecks::resolve_link( 'https://developers.cloudflare.com/dns/' ) );
		$this->assertSame( '', SecurityChecks::resolve_link( 'http://dash.cloudflare.com/x' ) );
		$this->assertSame( '', SecurityChecks::resolve_link( 'javascript:alert(1)' ) );
		$this->assertSame( '', SecurityChecks::resolve_link( 'https://dash.cloudflare.com.evil.example/' ) );
		$this->assertSame( 'TLS ECDSA P-256', \Pixelated\OriginLock\Cloudflare\Findings::class_title( 'tls_ecdsa_p256' ) );
	}

	/**
	 * "Not checked" rows link to Token permissions.
	 */
	public function test_not_checked_links_to_permissions() {
		$this->connect();
		$this->mock_cloudflare( null, null, array( 'absent' => true ) );
		SecurityChecks::refresh();
		ob_start();
		\Pixelated\OriginLock\Admin\View::security_checks_card();
		$html = (string) ob_get_clean();
		$this->assertStringContainsString( 'tab=key#pxol-permissions', $html );
		$this->assertStringNotContainsString( 'profile/api-tokens', $html );
	}

	/**
	 * Hide and show without reloading: the answer is the card as it now looks.
	 */
	public function test_hide_by_ajax() {
		// phpcs:disable WordPress.Security.NonceVerification.Missing -- Test fixture: the handler checks the nonce.
		$this->connect();
		$this->mock_cloudflare( array(), self::settings( 'off', '1.2', true ), array( 'absent' => true ) );
		SecurityChecks::refresh();
		wp_set_current_user( self::factory()->user->create( array( 'role' => 'administrator' ) ) );

		add_filter( 'wp_doing_ajax', '__return_true' );
		add_filter(
			'wp_die_ajax_handler',
			static fn() => static function () {
				throw new \RuntimeException( 'done' );
			}
		);
		$_POST    = array(
			'_pxol_nonce' => wp_create_nonce( 'pxol_check_visibility' ),
			'pxol_check'  => 'always-https',
			'pxol_hide'   => '1',
		);
		$_REQUEST = $_POST;
		ob_start();
		try {
			\Pixelated\OriginLock\Admin\Actions::check_visibility_ajax();
		} catch ( \RuntimeException $e ) {
			unset( $e );
		}
		$json = json_decode( (string) ob_get_clean(), true );
		$this->assertTrue( $json['success'] );
		$this->assertStringContainsString( 'Hidden checks (1)', $json['data']['html'] );
		$this->assertTrue( array_column( SecurityChecks::checks(), 'hidden', 'id' )['always-https'] );

		// A wrong nonce changes nothing.
		$_POST['_pxol_nonce'] = 'bad';
		$_POST['pxol_hide']   = '';
		$_REQUEST             = $_POST;
		ob_start();
		try {
			\Pixelated\OriginLock\Admin\Actions::check_visibility_ajax();
		} catch ( \RuntimeException $e ) {
			unset( $e );
		}
		ob_end_clean();
		$this->assertTrue( array_column( SecurityChecks::checks(), 'hidden', 'id' )['always-https'] );
		$_POST    = array();
		$_REQUEST = array();
		// phpcs:enable
	}
}
