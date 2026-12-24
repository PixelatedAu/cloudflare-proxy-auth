<?php
/**
 * Kadence Security integration.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock\Integrations;

/**
 * Kadence Security, formerly Solid Security and iThemes Security (checked
 * against 10.0.10).
 */
final class KadenceSecurity extends Integration {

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
		return 'kadence-security';
	}

	/**
	 * Name.
	 */
	public function name(): string {
		return 'Kadence Security';
	}

	/**
	 * Whether it is running.
	 */
	public function active(): bool {
		return class_exists( 'ITSEC_Core', false ) && class_exists( 'ITSEC_Modules' ) && class_exists( 'ITSEC_Lib' );
	}

	/**
	 * Version.
	 */
	public function version(): string {
		return (string) \ITSEC_Core::get_plugin_version();
	}

	/**
	 * "Hide Backend". Its address leads to wp-login.php with a token, so
	 * wp-login.php stays in use as well.
	 */
	public function login_url(): string {
		$slug = \ITSEC_Modules::get_setting( 'hide-backend', 'slug', '' );
		if ( ! \ITSEC_Modules::get_setting( 'hide-backend', 'enabled', false ) || \ITSEC_Core::is_temp_disable_modules_set() || ! is_string( $slug ) || '' === $slug ) {
			return '';
		}
		return get_site_url() . '/' . $slug;
	}

	/**
	 * Null until its proxy setting is chosen: it does not lock addresses out
	 * before then (see findings()).
	 */
	public function visitor_address(): ?string {
		return $this->knows_addresses() ? (string) \ITSEC_Lib::get_ip() : null;
	}

	/**
	 * Its own setting.
	 */
	public function address_fix(): ?Fix {
		return new Fix(
			__( 'In its global settings, set "Proxy Detection" to Manual and choose the CF-Connecting-IP header.', 'pixelated-origin-lock' ),
			'admin.php?page=itsec&path=%2Fsettings%2Fglobal#proxy',
			__( 'Open its settings', 'pixelated-origin-lock' ),
			is_multisite()
		);
	}

	/**
	 * Address detection left unconfigured, and XML-RPC turned off.
	 *
	 * @param Site $site This site.
	 * @return Finding[]
	 */
	public function findings( Site $site ): array {
		unset( $site );
		$findings = array();
		if ( ! $this->knows_addresses() ) {
			$findings[] = new Finding(
				'address-not-set',
				Finding::LOOK,
				__( 'It does not lock out attackers by address yet', 'pixelated-origin-lock' ),
				__( 'Its IP address detection has not been set up. Until it is, it keeps address-based lockouts off, so as not to lock out the wrong people.', 'pixelated-origin-lock' ),
				$this->address_fix()
			);
		}
		if ( 'disable' === \ITSEC_Modules::get_setting( 'wordpress-tweaks', 'disable_xmlrpc', '' ) ) {
			$findings[] = CommonFindings::xmlrpc_off( 'admin.php?page=itsec&path=%2Fsettings%2Fadvanced#wordpress-tweaks', is_multisite() );
		}
		return $findings;
	}

	/**
	 * Whether its IP detection is set up. Older versions had no such state.
	 */
	private function knows_addresses(): bool {
		return ! class_exists( 'ITSEC_Lib_IP_Detector' ) || \ITSEC_Lib_IP_Detector::is_configured();
	}
}
