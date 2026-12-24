<?php
/**
 * Context for the rules under "Top rules".
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock\Tests;

use Pixelated\OriginLock\Admin\View;
use Pixelated\OriginLock\Cloudflare\Activity;
use Pixelated\OriginLock\Cloudflare\RuleContext;

/**
 * Tests for RuleContext.
 */
class RuleContextTest extends TestCase {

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

		// The name shows the rule's requests; a link after the explanation says more.
		$cve = $html( 'React - RCE - CVE:CVE-2025-55182', 'firewallManaged', false );
		$this->assertMatchesRegularExpression( '#^<a class="pxol-show-latest"[^>]*>React - RCE - CVE:CVE-2025-55182</a>.* <a [^>]*/CVE-2025-55182"[^>]*>About CVE-2025-55182&nbsp;#', $cve );
		$this->assertSame( 2, substr_count( $cve, '<a ' ) );
		$this->assertStringContainsString( 'browser-integrity-check/" target="_blank" rel="noopener noreferrer">Cloudflare® documentation', $html( 'Browser Integrity Check', 'bic', true ) );

		// Several CVEs: the others are listed.
		$two = $html( 'X - RCE - CVE:CVE-2025-11111, CVE:CVE-2025-22222', 'firewallManaged', true );
		$this->assertSame( 3, substr_count( $two, '<a ' ) );
		$this->assertStringContainsString( '>About CVE-2025-22222&nbsp;', $two );

		// Nothing known: just the name, escaped.
		$this->assertMatchesRegularExpression( '#^<a [^>]*>&lt;b&gt;New</a>$#', $html( '<b>New', 'somethingNew', true ) );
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
