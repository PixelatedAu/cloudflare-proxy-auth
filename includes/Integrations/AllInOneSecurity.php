<?php
/**
 * All-In-One Security (AIOS) integration.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock\Integrations;

/**
 * All-In-One Security (checked against 5.5.1).
 */
final class AllInOneSecurity extends Integration {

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
		return 'all-in-one-security';
	}

	/**
	 * Name.
	 */
	public function name(): string {
		return 'All-In-One Security (AIOS)';
	}

	/**
	 * Whether it is running.
	 */
	public function active(): bool {
		return defined( 'AIO_WP_SECURITY_VERSION' ) && isset( $GLOBALS['aio_wp_security']->configs );
	}

	/**
	 * Version.
	 */
	public function version(): string {
		return (string) constant( 'AIO_WP_SECURITY_VERSION' );
	}

	/**
	 * "Rename login page". Its class is only loaded while that is on.
	 */
	public function login_url(): string {
		if ( ! $this->on( 'aiowps_enable_rename_login_page' ) || '' === (string) $this->config( 'aiowps_login_page_slug' ) || ! class_exists( 'AIOWPSecurity_Process_Renamed_Login_Page' ) ) {
			return '';
		}
		return (string) \AIOWPSecurity_Process_Renamed_Login_Page::new_login_url();
	}

	/**
	 * The address from its chosen setting. Its other function for this can
	 * ask outside services, so it is never used here.
	 */
	public function visitor_address(): ?string {
		if ( ! is_callable( array( 'AIOS_Helper', 'get_server_detected_user_ip_address' ) ) ) {
			return null;
		}
		$ip = \AIOS_Helper::get_server_detected_user_ip_address();
		return is_string( $ip ) ? $ip : null;
	}

	/**
	 * Its own setting.
	 */
	public function address_fix(): ?Fix {
		return new Fix(
			__( 'In its advanced settings, under IP address detection, choose HTTP_CF_CONNECTING_IP.', 'pixelated-origin-lock' ) . CommonFindings::early_firewall_note(),
			$this->main_site_page( 'admin.php?page=aiowpsec_settings&tab=advanced-settings' ),
			__( 'Open its settings', 'pixelated-origin-lock' )
		);
	}

	/**
	 * The secret login word, XML-RPC and application passwords.
	 *
	 * @param Site $site This site.
	 * @return Finding[]
	 */
	public function findings( Site $site ): array {
		unset( $site );
		$findings = array();
		$off      = defined( 'AIOS_DISABLE_COOKIE_BRUTE_FORCE_PREVENTION' ) && constant( 'AIOS_DISABLE_COOKIE_BRUTE_FORCE_PREVENTION' );
		if ( ! $off && $this->on( 'aiowps_enable_brute_force_attack_prevention' ) ) {
			$page  = 'admin.php?page=aiowpsec_brute_force&tab=cookie-based-brute-force-prevention';
			$label = __( 'Open its settings', 'pixelated-origin-lock' );
			if ( $this->on( 'aiowps_brute_force_attack_prevention_ajax_exception' ) ) {
				$findings[] = new Finding(
					'secret-word',
					Finding::INFO,
					__( 'The login page needs a secret word first', 'pixelated-origin-lock' ),
					__( 'Its cookie-based protection sends anyone away from the login page and the admin until they have opened an address holding the secret word. Keep that address at hand.', 'pixelated-origin-lock' ),
					new Fix( '', $page, $label )
				);
			} else {
				$findings[] = new Finding(
					'secret-word',
					Finding::LOOK,
					__( 'Its secret word blocks admin-ajax.php too', 'pixelated-origin-lock' ),
					__( 'Its cookie-based protection turns away everyone who has not opened the address with the secret word, and that includes admin-ajax.php. Forms and other features of the public site, MainWP and Wordfence scans use that file.', 'pixelated-origin-lock' ),
					new Fix( __( 'In its cookie-based protection settings, tick "Enable this if your site uses AJAX functionality."', 'pixelated-origin-lock' ), $page, $label )
				);
			}
		}
		if ( $this->blocks_xmlrpc() ) {
			$findings[] = CommonFindings::xmlrpc_off( $this->main_site_page( 'admin.php?page=aiowpsec_firewall&tab=php-rules&subtab=xmlrpc-pingback-protection' ) );
		}
		if ( $this->on( 'aiowps_disable_application_password' ) ) {
			$findings[] = CommonFindings::application_passwords_off( 'admin.php?page=aiowpsec_usersec&tab=additional' );
		}
		return $findings;
	}

	/**
	 * A settings page that only exists on a network's main site.
	 *
	 * @param string $page Page.
	 */
	private function main_site_page( string $page ): string {
		return is_main_site() ? $page : '';
	}

	/**
	 * Kept in its firewall's own settings, not in the WordPress option.
	 */
	private function blocks_xmlrpc(): bool {
		$firewall = 'AIOS_Firewall_Resource';
		if ( ! class_exists( $firewall ) ) {
			return false;
		}
		$config = $firewall::request( $firewall::CONFIG );
		return is_object( $config ) && (bool) $config->get_value( 'aiowps_enable_pingback_firewall' );
	}

	/**
	 * Whether one of its switches is on.
	 *
	 * @param string $key Setting.
	 */
	private function on( string $key ): bool {
		return '1' === (string) $this->config( $key );
	}

	/**
	 * One of its settings.
	 *
	 * @param string $key Setting.
	 * @return mixed
	 */
	private function config( string $key ) {
		return $GLOBALS['aio_wp_security']->configs->get_value( $key );
	}
}
