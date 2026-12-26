<?php
/**
 * Wordfence integration.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock\Integrations;

/**
 * Wordfence (free and paid; checked against 9.2.1).
 */
final class Wordfence extends Integration {

	/**
	 * Contract version.
	 */
	public function contract(): int {
		return 1;
	}

	/**
	 * Id.
	 */
	public function id(): string {
		return 'wordfence';
	}

	/**
	 * Name.
	 */
	public function name(): string {
		return 'Wordfence';
	}

	/**
	 * Its constant is set even where it refuses to load (old PHP), so the
	 * classes used here are checked too.
	 */
	public function active(): bool {
		return defined( 'WORDFENCE_VERSION' ) && class_exists( 'wfConfig', false ) && class_exists( 'wfUtils', false );
	}

	/**
	 * Version.
	 */
	public function version(): string {
		return (string) constant( 'WORDFENCE_VERSION' );
	}

	/**
	 * Worked out afresh: wfUtils::getIP() may answer from a cache.
	 */
	public function visitor_address(): ?string {
		$found = \wfUtils::getIPAndServerVariable();
		return is_array( $found ) ? (string) ( $found[0] ?? '' ) : null;
	}

	/**
	 * Its own setting.
	 */
	public function address_fix(): ?Fix {
		return new Fix(
			__( 'In Wordfence, set "How does Wordfence get IPs" to the option that uses the Cloudflare® "CF-Connecting-IP" header.', 'pixelated-origin-lock' ) . ( defined( 'WFWAF_AUTO_PREPEND' ) && WFWAF_AUTO_PREPEND ? CommonFindings::early_firewall_note() : '' ),
			'admin.php?page=Wordfence&subpage=global_options',
			__( 'Open Wordfence options', 'pixelated-origin-lock' ),
			is_multisite()
		);
	}

	/**
	 * Scans start with a request to the site's own admin-ajax.php.
	 *
	 * @return Need[]
	 */
	public function needs(): array {
		return array(
			new Need( Need::SELF_REQUESTS, __( 'Starting scans', 'pixelated-origin-lock' ) ),
			new Need( Need::ADMIN_AJAX, __( 'Starting and running scans', 'pixelated-origin-lock' ) ),
		);
	}

	/**
	 * Scans that could not start, and application passwords.
	 *
	 * @param Site $site This site.
	 * @return Finding[]
	 */
	public function findings( Site $site ): array {
		unset( $site );
		$findings = array();
		if ( class_exists( 'wfIssues' ) && in_array( \wfIssues::hasScanFailed(), array( 'starttimeout', 'callbackfailed' ), true ) ) {
			$findings[] = new Finding(
				'scan-not-starting',
				Finding::LOOK,
				__( 'Its last scan could not start', 'pixelated-origin-lock' ),
				__( 'A scan starts with a request to this site\'s admin-ajax.php, from your own server or, if that fails, from the servers of Wordfence. Bot Fight Mode in Cloudflare® can stop both.', 'pixelated-origin-lock' ),
				new Fix(
					__( 'Check that your server\'s addresses are listed in Settings > Server addresses. If Bot Fight Mode is on in Cloudflare®, allow your server\'s public address with an IP Access rule (and the addresses Wordfence lists for its servers, if you use "Start all scans remotely"), or turn Bot Fight Mode off. Then start a scan again.', 'pixelated-origin-lock' ),
					'admin.php?page=WordfenceScan',
					__( 'Open Wordfence scans', 'pixelated-origin-lock' ),
					is_multisite()
				)
			);
		}
		if ( \wfConfig::get( 'loginSec_disableApplicationPasswords' ) ) {
			$findings[] = CommonFindings::application_passwords_off( 'admin.php?page=WordfenceWAF&subpage=waf_options#wf-option-loginSec-disableApplicationPasswords-label', is_multisite() );
		}
		return $findings;
	}
}
