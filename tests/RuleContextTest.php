<?php
/**
 * Context and tags for the rules under "Top rules".
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock\Tests;

use Pixelated\OriginLock\Admin\View;
use Pixelated\OriginLock\Cloudflare\Activity;
use Pixelated\OriginLock\Cloudflare\ApiClient;
use Pixelated\OriginLock\Cloudflare\DashboardLinks;
use Pixelated\OriginLock\Cloudflare\RuleContext;
use Pixelated\OriginLock\Cloudflare\RuleTags;
use Pixelated\OriginLock\Cloudflare\TokenPermissions;
use Pixelated\OriginLock\KeyManager;
use Pixelated\OriginLock\Settings;
use Pixelated\OriginLock\Support\Store;

/**
 * Tests for RuleContext and RuleTags.
 */
class RuleContextTest extends TestCase {

	private const ZONE    = 'ffffffffffffffffffffffffffffffff';
	private const ACCOUNT = 'abababababababababababababababab';
	private const RULESET = 'cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd';

	/**
	 * Connect to a zone without talking to Cloudflare.
	 */
	private function connect(): void {
		KeyManager::create_pending();
		KeyManager::promote_pending( 'test' );
		ApiClient::store_token( str_repeat( 'a', 40 ) );
		Settings::update(
			array(
				'key_source'    => Settings::KEY_SOURCE_API,
				'cf_zone_id'    => self::ZONE,
				'cf_account_id' => self::ACCOUNT,
				'cf_zone_name'  => 'example.org',
			)
		);
	}

	/**
	 * Answer the two ruleset reads.
	 */
	private function mock_rulesets(): void {
		$this->mock_http(
			function ( $url ) {
				$result = str_ends_with( $url, '/rulesets' )
					? array(
						array(
							'id'    => self::RULESET,
							'kind'  => 'managed',
							'phase' => 'http_request_firewall_managed',
						),
						array(
							'id'    => str_repeat( '1', 32 ),
							'kind'  => 'managed',
							'phase' => 'ddos_l7',
						),
						array(
							'id'    => str_repeat( '2', 32 ),
							'kind'  => 'custom',
							'phase' => 'http_request_firewall_custom',
						),
					)
					: array(
						'rules' => array(
							array(
								'description' => 'Wordpress - Special Thing',
								'categories'  => array( 'wordpress', 'sqli', 'cve-2018-12895' ),
								'expression'  => 'secret-expression',
							),
							array( 'description' => 'No tags' ),
						),
					);
				return self::response(
					200,
					array(
						'success' => true,
						'errors'  => array(),
						'result'  => $result,
					)
				);
			}
		);
	}

	/**
	 * Managed rules are explained by attack type, whatever the product.
	 *
	 * @dataProvider managed_rules
	 *
	 * @param string $rule     Rule.
	 * @param string $expected Part of the text.
	 */
	public function test_managed_rules( string $rule, string $expected ) {
		$context = RuleContext::of( $rule, 'firewallManaged' );
		$this->assertStringContainsString( $expected, $context['text'] );
		$this->assertFalse( $context['own'] );
		$this->assertStringNotContainsString( 'should keep private.', $context['text'], 'The specific meaning only' );
	}

	/**
	 * Rule names seen on real sites.
	 */
	public static function managed_rules(): array {
		return array(
			array( 'Information Disclosure - Common Files', 'left behind by accident' ),
			array( 'Information Disclosure - File Extension', 'type of file' ),
			array( 'Microsoft ASP.NET - Code Injection - CVE:CVE-2026-142748', 'program code' ),
			array( 'React - RCE - CVE:CVE-2025-55182', 'own program on the server' ),
			array( 'Version Control - Information Disclosure', 'Git or SVN' ),
			array( 'Vulnerability scanner activity', 'site after site' ),
			array( 'Wordpress - Broken Access Control - Update Script', 'update scripts' ),
			array( 'Wordpress - Broken Access Control, File Inclusion', 'load a file' ),
			array( 'Wordpress - Command Injection', 'operating system commands' ),
			array( 'Wordpress - Remote Code Execution - CVE:CVE-2026-63030', 'own program on the server' ),
			array( 'Wordpress - SQL Injection - CVE:CVE-2026-60137 ', 'database commands' ),
			array( 'Wordpress - XSS - CVE:CVE-2026-64638', 'plant a script' ),
			array( 'Something New', 'keeps up to date' ),
		);
	}

	/**
	 * CVE numbers link to Cloudflare Radar.
	 */
	public function test_cve_links() {
		$this->assertSame(
			array( 'CVE-2025-55182' => 'https://radar.cloudflare.com/zero-wire/cves/CVE-2025-55182' ),
			RuleContext::of( 'React - RCE - CVE:CVE-2025-55182', 'firewallManaged' )['cves']
		);
		$this->assertSame( array(), RuleContext::of( 'WordPress - Command Injection', 'firewallManaged' )['cves'] );
	}

	/**
	 * The source decides whose rule it is, never the name.
	 */
	public function test_sources() {
		$own = RuleContext::of( 'Block SQL injection CVE-2025-55182', 'firewallCustom' );
		$this->assertTrue( $own['own'] );
		$this->assertStringContainsString( 'Your own rule', $own['text'] );
		$this->assertSame( array(), $own['cves'] );

		$this->assertStringContainsString( 'browser-integrity-check', RuleContext::of( 'Browser Integrity Check', 'bic' )['docs'] );
		$this->assertStringContainsString( '/super-bot-fight-mode/', RuleContext::of( 'manage definite bots', 'botFight' )['docs'] );
		$this->assertStringContainsString( '/bot-fight-mode/', RuleContext::of( 'Bot Fight Mode', 'botFight' )['docs'] );
		$this->assertTrue( RuleContext::of( 'manage definite bots', 'firewallCustom' )['own'] );

		$unknown = RuleContext::of( 'New thing', 'somethingNew' );
		$this->assertSame( '', $unknown['text'] . $unknown['docs'] );
	}

	/**
	 * Read-only administrators get no links into the dashboard.
	 */
	public function test_display() {
		$html = static function ( string $rule, string $source, bool $manager ): string {
			ob_start();
			View::rule( $rule, RuleContext::of( $rule, $source ), $manager );
			return (string) ob_get_clean();
		};
		$own  = 'WordPress Admin IP Restriction';
		$this->assertStringContainsString( 'dash.cloudflare.com', $html( $own, 'firewallCustom', true ) );
		$this->assertStringNotContainsString( 'dash.cloudflare.com', $html( $own, 'firewallCustom', false ) );

		// The name is the link, and says where it goes.
		$cve = $html( 'React - RCE - CVE:CVE-2025-55182', 'firewallManaged', false );
		$this->assertMatchesRegularExpression( '#^<a [^>]*/CVE-2025-55182"[^>]* title="About CVE-2025-55182">React - RCE - CVE:CVE-2025-55182&nbsp;#', $cve );
		$this->assertSame( 1, substr_count( $cve, '<a ' ) );
		$this->assertStringContainsString( 'title="Cloudflare® documentation">Browser Integrity Check', $html( 'Browser Integrity Check', 'bic', true ) );

		// Several CVEs: the others are listed.
		$two = $html( 'X - RCE - CVE:CVE-2025-11111, CVE:CVE-2025-22222', 'firewallManaged', true );
		$this->assertSame( 2, substr_count( $two, '<a ' ) );
		$this->assertStringContainsString( '>About CVE-2025-22222&nbsp;', $two );

		// Nothing known: just the name, escaped.
		$this->assertSame( '&lt;b&gt;New', $html( '<b>New', 'somethingNew', true ) );
	}

	/**
	 * Tags are read from the account's managed rulesets, without expressions.
	 */
	public function test_tags() {
		$this->connect();
		$this->mock_rulesets();
		$this->assertSame( '', RuleTags::refresh()['error'] );
		$this->assertCount( 2, $this->requests, 'The list and the one managed firewall ruleset' );
		$this->assertStringContainsString( '/accounts/' . self::ACCOUNT . '/rulesets/' . self::RULESET, $this->requests[1]['url'] );
		$this->assertStringNotContainsString( 'secret-expression', (string) wp_json_encode( RuleTags::last() ) );

		$context = RuleContext::of( 'WordPress - Special Thing', 'firewallManaged' );
		$this->assertSame( array( 'WordPress', 'SQL injection' ), $context['tags'] );
		$this->assertArrayHasKey( 'CVE-2018-12895', $context['cves'] );
		$this->assertStringContainsString( 'database commands', $context['text'], 'Explained by its tags' );
		$this->assertSame( TokenPermissions::OK, array_column( TokenPermissions::all(), 'status', 'key' )['account_waf'] );

		RuleTags::scheduled_refresh();
		$this->assertCount( 2, $this->requests, 'Once a day' );

		// A failure keeps them; disconnecting forgets them.
		$this->mock_http( static fn() => new \WP_Error( 'http_request_failed', 'down' ) );
		$this->assertSame( 'failed', RuleTags::refresh()['error'] );
		$this->assertNotSame( array(), RuleTags::of( 'WordPress - Special Thing' ) );
		ApiClient::forget_token();
		$this->assertNull( RuleTags::last() );
		$this->assertContains( RuleTags::OPTION, Store::all_names() );
	}

	/**
	 * Without the account permission nothing is reported as missing, and
	 * the token link does not ask for it.
	 */
	public function test_permission_is_an_extra() {
		$this->connect();
		$this->mock_http(
			static fn() => self::response(
				403,
				array(
					'success' => false,
					'errors'  => array(
						array(
							'code'    => 10000,
							'message' => 'Authentication error',
						),
					),
				)
			)
		);
		$this->assertSame( 'no_permission', RuleTags::refresh()['error'] );
		$this->assertSame( TokenPermissions::NOT_SET, array_column( TokenPermissions::all(), 'status', 'key' )['account_waf'] );
		$this->assertSame( array(), TokenPermissions::missing() );
		$this->assertStringNotContainsString( 'account_waf', rawurldecode( DashboardLinks::token_template( 'example.org' ) ) );

		ob_start();
		View::token_permissions_card();
		$html = (string) ob_get_clean();
		$this->assertStringContainsString( 'Not added', $html );
		$this->assertStringContainsString( 'How to add Account WAF: Read', $html );
		$this->assertStringNotContainsString( 'How to add the missing permissions', $html );
	}

	/**
	 * Top rules carry the source that used the name most.
	 */
	public function test_summary_has_sources() {
		$event   = static fn( string $rule, string $source, int $weight ) => Activity::event(
			array(
				'action'         => 'block',
				'source'         => $source,
				'description'    => $rule,
				'sampleInterval' => $weight,
			)
		);
		$summary = Activity::summary( array( $event( 'A', 'firewallCustom', 1 ), $event( 'A', 'firewallManaged', 5 ), $event( '', 'bic', 2 ) ) );
		$this->assertSame( array( 'firewallManaged', 'bic' ), array_column( $summary['rules'], 'source' ) );
	}
}
