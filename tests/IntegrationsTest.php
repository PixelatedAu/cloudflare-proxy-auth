<?php
/**
 * Integrations with other plugins, and the hardening report.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock\Tests;

use Pixelated\OriginLock\Abilities;
use Pixelated\OriginLock\Admin\HardeningView;
use Pixelated\OriginLock\Integrations\Finding;
use Pixelated\OriginLock\Integrations\Fix;
use Pixelated\OriginLock\Integrations\Integration;
use Pixelated\OriginLock\Integrations\Need;
use Pixelated\OriginLock\Integrations\Registry;
use Pixelated\OriginLock\Integrations\Report;
use Pixelated\OriginLock\Integrations\Site;
use Pixelated\OriginLock\Integrations\VisitorAddress;
use Pixelated\OriginLock\Logger;
use Pixelated\OriginLock\Settings;

/**
 * The adapters for real plugins are thin; these tests cover what they plug into.
 */
final class IntegrationsTest extends TestCase {

	private const CF_ADDRESS = '104.16.0.5';
	private const VISITOR    = '203.0.113.9';

	/**
	 * A request through Cloudflare.
	 *
	 * @param array<string, string> $extra Changes.
	 * @return array<string, string>
	 */
	private static function server( array $extra = array() ): array {
		return array_merge(
			array(
				'REMOTE_ADDR'           => self::CF_ADDRESS,
				'HTTP_CF_RAY'           => 'a1-SYD',
				'HTTP_CF_CONNECTING_IP' => self::VISITOR,
			),
			$extra
		);
	}

	/**
	 * An integration that answers as told. A Throwable answer is thrown.
	 *
	 * @param array<string, mixed> $answers Method => answer.
	 */
	private static function integration( array $answers = array() ): Integration {
		return new class( $answers ) extends Integration {
			/**
			 * Keep the answers.
			 *
			 * @param array<string, mixed> $answers Method => answer.
			 */
			public function __construct( private array $answers ) {}

			/**
			 * Give an answer.
			 *
			 * @param string $method   Method.
			 * @param mixed  $fallback Default answer.
			 * @return mixed
			 * @throws \Throwable When told to.
			 */
			private function answer( string $method, $fallback ) {
				$answer = array_key_exists( $method, $this->answers ) ? $this->answers[ $method ] : $fallback;
				if ( $answer instanceof \Throwable ) {
					throw $answer;
				}
				return $answer;
			}

			// phpcs:disable Squiz.Commenting.FunctionComment.Missing -- Plain answers.
			public function contract(): int {
				return $this->answer( 'contract', 1 );
			}
			public function id(): string {
				return $this->answer( 'id', 'example' );
			}
			public function name(): string {
				return $this->answer( 'name', 'Example Security' );
			}
			public function kind(): string {
				return $this->answer( 'kind', self::SECURITY );
			}
			public function active(): bool {
				return $this->answer( 'active', true );
			}
			public function version(): string {
				return $this->answer( 'version', '1.2' );
			}
			public function connected(): ?bool {
				return $this->answer( 'connected', null );
			}
			public function login_url(): string {
				return $this->answer( 'login_url', '' );
			}
			public function visitor_address(): ?string {
				return $this->answer( 'visitor_address', null );
			}
			public function address_fix(): ?Fix {
				return $this->answer( 'address_fix', null );
			}
			public function needs(): array {
				return $this->answer( 'needs', array() );
			}
			public function findings( Site $site ): array {
				return $this->answer( 'findings', array() );
			}
			// phpcs:enable
		};
	}

	/**
	 * Register integrations through the public filter (reset after the test).
	 *
	 * @param mixed ...$integrations Integrations.
	 */
	private static function add( ...$integrations ): void {
		add_filter( 'pxol_integrations', static fn( $added ) => array_merge( $added, $integrations ) );
	}

	/**
	 * Report of the only active integration.
	 *
	 * @param array<string, string>|null $server Request.
	 * @return array<string, mixed>
	 */
	private static function plugin( ?array $server = null ): array {
		$plugins = Report::build( $server ?? self::server() )['plugins'];
		self::assertCount( 1, $plugins );
		return $plugins[0];
	}

	/**
	 * How many problems with integrations were logged.
	 */
	private static function logged(): int {
		return (int) Logger::query( array( 'search' => 'integration with another plugin' ) )['total'];
	}

	/**
	 * With none of the plugins installed, every built-in one is known and inactive.
	 */
	public function test_built_in_integrations_are_inactive_without_their_plugins(): void {
		$this->assertSame(
			array( 'wordfence', 'kadence-security', 'limit-login-attempts-reloaded', 'all-in-one-security', 'really-simple-security', 'managewp', 'mainwp', 'jetpack' ),
			array_keys( Registry::all() )
		);
		$this->assertSame( array(), Registry::active() );
		$this->assertSame( 0, self::logged() );
	}

	/**
	 * Unusable integrations are left out and logged; the rest carry on.
	 */
	public function test_unusable_integrations_are_skipped(): void {
		self::add(
			'not an object',
			new \stdClass(),
			self::integration( array( 'id' => 'Bad Id' ) ),
			self::integration( array( 'id' => 'wordfence' ) ),
			self::integration(
				array(
					'id'       => 'from-the-future',
					'contract' => Registry::CONTRACT + 1,
				)
			),
			self::integration( array( 'id' => new \RuntimeException( 'broken id' ) ) ),
			self::integration()
		);
		$active = Registry::active();
		$this->assertSame( array( 'example' ), array_keys( $active ) );
		$this->assertInstanceOf( \Pixelated\OriginLock\Integrations\Wordfence::class, Registry::all()['wordfence'] );
		$this->assertGreaterThanOrEqual( 5, self::logged() );
	}

	/**
	 * A filter that fails or returns nonsense leaves the built-in ones.
	 */
	public function test_a_failing_filter_does_not_break_the_list(): void {
		add_filter( 'pxol_integrations', static fn() => null );
		$this->assertCount( 8, Registry::all() );
		add_filter(
			'pxol_integrations',
			static function () {
				throw new \Error( 'filter broke' );
			}
		);
		$this->assertCount( 8, Registry::all() );
	}

	/**
	 * An integration that fails at every question still gets a row.
	 */
	public function test_a_failing_integration_is_contained(): void {
		$error = new \Error( 'boom' );
		self::add( self::integration( array_fill_keys( array( 'name', 'kind', 'version', 'connected', 'login_url', 'visitor_address', 'address_fix', 'needs', 'findings' ), $error ) ) );
		$plugin = self::plugin();
		$this->assertSame( 'example', $plugin['name'] );
		$this->assertSame( array(), $plugin['items'] );
		$this->assertSame( array(), $plugin['needs'] );
		$this->assertSame( 1, self::logged(), 'The same failure is logged once per request.' );
	}

	/**
	 * One that fails when asked whether it is active counts as inactive.
	 */
	public function test_failing_active_counts_as_inactive(): void {
		self::add( self::integration( array( 'active' => new \Error( 'no' ) ) ) );
		$this->assertSame( array(), Registry::active() );
	}

	/**
	 * Whose address was seen, on a verified request.
	 */
	public function test_compares_addresses(): void {
		$this->assertSame( VisitorAddress::VISITOR, VisitorAddress::compare( self::VISITOR, self::server() ) );
		$this->assertSame( VisitorAddress::CLOUDFLARE, VisitorAddress::compare( self::CF_ADDRESS, self::server() ) );
		$this->assertSame( VisitorAddress::OTHER, VisitorAddress::compare( '10.0.0.4', self::server() ) );
		$this->assertSame( VisitorAddress::UNKNOWN, VisitorAddress::compare( '', self::server() ) );
		$this->assertSame( VisitorAddress::VISITOR, VisitorAddress::compare( '2001:DB8:0::1', self::server( array( 'HTTP_CF_CONNECTING_IP' => '2001:db8::1' ) ) ) );
	}

	/**
	 * The visitor-address header proves nothing on a request that is not from Cloudflare.
	 */
	public function test_an_unverified_request_is_not_compared(): void {
		$direct = self::server( array( 'REMOTE_ADDR' => '198.51.100.7' ) );
		$this->assertFalse( VisitorAddress::verified( $direct ) );
		$this->assertSame( VisitorAddress::UNKNOWN, VisitorAddress::compare( self::VISITOR, $direct ) );
		$this->assertFalse( VisitorAddress::verified( self::server( array( 'HTTP_CF_CONNECTING_IP' => '' ) ) ) );
		$this->assertFalse( VisitorAddress::verified( self::server( array( 'HTTP_CF_CONNECTING_IP' => '104.16.0.9' ) ) ), 'A Cloudflare service has a Cloudflare address of its own.' );
	}

	/**
	 * The secret key also proves a request, where the server restored the visitor's address.
	 */
	public function test_the_key_verifies_a_request_with_a_restored_address(): void {
		update_option(
			'pxol_keys',
			array_merge( \Pixelated\OriginLock\KeyManager::state(), array( 'current' => 'test-key-value' ) )
		);
		$header = \Pixelated\OriginLock\Probe::header_server_key( (string) Settings::get( 'header_name' ) );
		$server = self::server(
			array(
				'REMOTE_ADDR' => self::VISITOR,
				$header       => 'test-key-value',
			)
		);
		$this->assertSame( VisitorAddress::VISITOR, VisitorAddress::compare( self::VISITOR, $server ) );
		$this->assertSame( 'ok', Report::build( $server )['server'][0]['status'] );
		$server[ $header ] = 'wrong';
		$this->assertSame( VisitorAddress::UNKNOWN, VisitorAddress::compare( self::VISITOR, $server ) );
	}

	/**
	 * A plugin that records Cloudflare's address needs a look, with its own directions.
	 */
	public function test_warns_when_a_plugin_sees_cloudflare(): void {
		Settings::update( array( 'mode' => Settings::MODE_ENFORCE ) );
		self::add(
			self::integration(
				array(
					'visitor_address' => self::CF_ADDRESS,
					'address_fix'     => new Fix( 'Choose the header.', 'admin.php?page=example', 'Open' ),
				)
			)
		);
		$item = self::plugin()['items'][0];
		$this->assertSame( 'look', $item['status'] );
		$this->assertSame( 'Choose the header.', $item['fix'] );
		$this->assertSame( admin_url( 'admin.php?page=example' ), $item['url'] );
		$this->assertSame( 'not_checked', self::plugin( array( 'REMOTE_ADDR' => '198.51.100.7' ) )['items'][0]['status'] );
	}

	/**
	 * No address leaves the report, whatever it finds.
	 */
	public function test_no_address_is_returned_or_logged(): void {
		self::add( self::integration( array( 'visitor_address' => '10.9.8.7' ) ) );
		foreach ( array( self::server(), self::server( array( 'REMOTE_ADDR' => '127.0.0.1' ) ), self::server( array( 'REMOTE_ADDR' => '198.51.100.7' ) ) ) as $server ) {
			$json = (string) wp_json_encode( Report::build( $server ) );
			foreach ( array( self::VISITOR, self::CF_ADDRESS, '10.9.8.7', '198.51.100.7' ) as $ip ) {
				$this->assertStringNotContainsString( $ip, $json );
			}
		}
		$this->assertSame( 0, self::logged() );
	}

	/**
	 * Requests through a tunnel or local proxy are pointed out, once.
	 */
	public function test_points_out_requests_from_the_server_itself(): void {
		$items = Report::build( self::server( array( 'REMOTE_ADDR' => '127.0.0.1' ) ) )['server'];
		$this->assertSame( array( 'arrives-locally' ), array_column( $items, 'id' ) );
		$this->assertSame( 'look', $items[0]['status'] );
		$this->assertFalse( VisitorAddress::arrives_locally( array( 'REMOTE_ADDR' => '127.0.0.1' ) ), 'The server\'s own requests are normal.' );
		$this->assertFalse( VisitorAddress::arrives_locally( self::server() ) );
	}

	/**
	 * Only this site's login address is believed.
	 */
	public function test_moved_login_page(): void {
		self::add( self::integration( array( 'login_url' => home_url( '/staff' ) ) ) );
		$plugin = self::plugin();
		$this->assertSame( home_url( '/staff' ), $plugin['login_url'] );
		$this->assertSame( 'login-moved', $plugin['items'][0]['id'] );
		remove_all_filters( 'pxol_integrations' );

		foreach ( array( 'https://evil.example/login', 'javascript:alert(1)', 'staff' ) as $url ) {
			self::add( self::integration( array( 'login_url' => $url ) ) );
			$this->assertSame( '', self::plugin()['login_url'] );
			$this->assertSame( array(), self::plugin()['items'] );
			remove_all_filters( 'pxol_integrations' );
		}
	}

	/**
	 * What needs a look comes first, and unknown statuses are not alarms.
	 */
	public function test_findings_are_ordered_and_checked(): void {
		self::add(
			self::integration(
				array(
					'findings' => array(
						new Finding( 'a', Finding::INFO, 'A', 'a' ),
						'nonsense',
						new Finding( 'b', 'critical', 'B', 'b' ),
						new Finding( 'c', Finding::LOOK, 'C', 'c' ),
					),
				)
			)
		);
		$items = self::plugin()['items'];
		$this->assertSame( array( 'c', 'a', 'b' ), array_column( $items, 'id' ) );
		$this->assertSame( array( 'look', 'info', 'info' ), array_column( $items, 'status' ) );
	}

	/**
	 * Needs come from a fixed list, and a tool that is not connected has none.
	 */
	public function test_needs(): void {
		$needs = array( new Need( Need::ADMIN_AJAX, 'Syncing' ), new Need( '/wp-login.php', 'Please' ) );
		self::add( self::integration( array( 'needs' => $needs ) ) );
		$this->assertSame( array( Need::ADMIN_AJAX ), array_column( self::plugin()['needs'], 'way' ) );
		remove_all_filters( 'pxol_integrations' );
		self::add(
			self::integration(
				array(
					'needs'     => $needs,
					'connected' => false,
				)
			)
		);
		$this->assertSame( array(), self::plugin()['needs'] );
	}

	/**
	 * A fix can only lead to a page of this site's admin.
	 */
	public function test_fix_stays_in_the_admin(): void {
		$this->assertSame( admin_url( 'options-general.php?page=x&tab=y' ), ( new Fix( '', 'options-general.php?page=x&tab=y' ) )->url() );
		foreach ( array( '', 'https://evil.example/a.php', '//evil.example/a.php', '../wp-login.php', 'javascript:alert(1)' ) as $page ) {
			$this->assertSame( '', ( new Fix( '', $page ) )->url() );
		}
	}

	/**
	 * People with application passwords are counted; someone who revoked theirs is not.
	 */
	public function test_counts_application_passwords(): void {
		$this->assertSame( 0, Report::build( self::server() )['application_passwords']['people'] );
		$one = self::factory()->user->create();
		$two = self::factory()->user->create();
		\WP_Application_Passwords::create_new_application_password( $one, array( 'name' => 'Phone' ) );
		\WP_Application_Passwords::create_new_application_password( $one, array( 'name' => 'Assistant' ) );
		\WP_Application_Passwords::create_new_application_password( $two, array( 'name' => 'Phone' ) );
		$this->assertSame( 2, Report::build( self::server() )['application_passwords']['people'] );
		\WP_Application_Passwords::delete_all_application_passwords( $two );
		$this->assertSame( 1, Report::build( self::server() )['application_passwords']['people'] );
	}

	/**
	 * The page escapes what integrations say and links its places.
	 */
	public function test_the_page_escapes_integrations(): void {
		self::add(
			self::integration(
				array(
					'name'     => '<script>x</script>',
					'findings' => array( new Finding( 'a', Finding::LOOK, '<b>T</b>', '<i>M</i>', new Fix( '<u>F</u> Settings > Server addresses', 'admin.php?page=x"onclick="y', '<s>L</s>' ) ) ),
				)
			)
		);
		$_SERVER['REMOTE_ADDR'] = '127.0.0.1';
		ob_start();
		HardeningView::render();
		$html = (string) ob_get_clean();
		foreach ( array( '<script', '<b>', '<i>', '<u>', '<s>', 'x"onclick' ) as $raw ) {
			$this->assertStringNotContainsString( $raw, $html );
		}
		$this->assertStringContainsString( 'tab=server', $html );
	}

	/**
	 * The ability's answer matches its schema and it is read-only.
	 */
	public function test_ability(): void {
		if ( ! function_exists( 'wp_get_ability' ) ) {
			$this->markTestSkipped( 'No Abilities API.' );
		}
		wp_set_current_user( self::factory()->user->create( array( 'role' => 'administrator' ) ) );
		self::add(
			self::integration(
				array(
					'findings' => array( new Finding( 'a', Finding::LOOK, 'T', 'M' ) ),
					'needs'    => array( new Need( Need::ADMIN_AJAX, 'Syncing' ) ),
				)
			)
		);
		$ability = wp_get_ability( Abilities::GET_HARDENING );
		$this->assertNotNull( $ability );
		$this->assertTrue( $ability->get_meta()['annotations']['readonly'] );
		$result = $ability->execute();
		$this->assertIsArray( $result );
		$this->assertSame( 'example', $result['plugins'][0]['id'] );
		wp_set_current_user( self::factory()->user->create( array( 'role' => 'editor' ) ) );
		$this->assertWPError( $ability->execute() );
	}

	/**
	 * Directions to trust the address header come with what has to be safe first.
	 */
	public function test_address_directions_say_what_must_be_safe_first(): void {
		$fix = new Fix( 'Choose the header.', 'admin.php?page=example', 'Open' );
		update_option( 'pxol_keys', array_merge( \Pixelated\OriginLock\KeyManager::state(), array( 'current' => 'test-key-value' ) ) );
		self::add(
			self::integration(
				array(
					'visitor_address' => self::CF_ADDRESS,
					'address_fix'     => $fix,
					'findings'        => array( new Finding( 'same', Finding::LOOK, 'T', 'M', $fix ) ),
				)
			)
		);
		foreach ( self::plugin()['items'] as $item ) {
			$this->assertStringStartsWith( 'First turn on blocking', $item['fix'] );
		}
		Settings::update( array( 'mode' => Settings::MODE_ENFORCE ) );
		$this->assertSame( 'Choose the header.', self::plugin()['items'][0]['fix'] );

		$header = \Pixelated\OriginLock\Probe::header_server_key( (string) Settings::get( 'header_name' ) );
		$local  = self::server(
			array(
				'REMOTE_ADDR' => '127.0.0.1',
				$header       => 'test-key-value',
			)
		);
		foreach ( self::plugin( $local )['items'] as $item ) {
			$this->assertStringStartsWith( 'First make sure nobody can reach the server', $item['fix'] );
		}
	}

	/**
	 * XML-RPC turned off needs a look only while a tool relies on it.
	 */
	public function test_xmlrpc_off_conflicts_with_a_connected_tool(): void {
		$security = self::integration( array( 'findings' => array( \Pixelated\OriginLock\Integrations\CommonFindings::xmlrpc_off( 'admin.php?page=x' ) ) ) );
		$tool     = array(
			'id'    => 'tool',
			'name'  => 'Jetpack',
			'needs' => array( new Need( Need::XMLRPC_JETPACK, 'Sync' ) ),
		);
		self::add( $security, self::integration( $tool ) );
		$item = Report::build( self::server() )['plugins'][0]['items'][0];
		$this->assertSame( 'look', $item['status'] );
		$this->assertStringContainsString( 'Jetpack is active', $item['meaning'] );
		remove_all_filters( 'pxol_integrations' );
		self::add( $security, self::integration( $tool + array( 'connected' => false ) ) );
		$this->assertSame( 'info', Report::build( self::server() )['plugins'][0]['items'][0]['status'] );
	}

	/**
	 * What an integration's error says is never logged: it could hold an address.
	 */
	public function test_error_messages_are_not_logged(): void {
		self::add(
			self::integration(
				array(
					'id'              => 'leaky',
					'visitor_address' => new \RuntimeException( 'Invalid IP 203.0.113.77' ),
				)
			)
		);
		self::plugin();
		$rows = Logger::query( array( 'search' => 'integration with another plugin' ) );
		$this->assertSame( 1, (int) $rows['total'] );
		$json = (string) wp_json_encode( $rows );
		$this->assertStringNotContainsString( '203.0.113.77', $json );
		$this->assertStringContainsString( 'leaky', $json );
		$this->assertStringContainsString( 'RuntimeException', $json );
	}
}
