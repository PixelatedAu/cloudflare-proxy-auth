<?php
/**
 * Really Simple Security integration.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock\Integrations;

/**
 * Really Simple Security (free, checked against 9.8.5). Moving the login
 * page is a paid feature whose code could not be read; its settings can.
 */
final class ReallySimpleSecurity extends Integration {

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
		return 'really-simple-security';
	}

	/**
	 * Name.
	 */
	public function name(): string {
		return 'Really Simple Security';
	}

	/**
	 * Whether it is running.
	 */
	public function active(): bool {
		return defined( 'rsssl_version' ) && function_exists( 'rsssl_get_option' );
	}

	/**
	 * Version.
	 */
	public function version(): string {
		return (string) constant( 'rsssl_version' );
	}

	/**
	 * Only the paid version moves the login page; its settings can remain
	 * after going back to the free one.
	 */
	public function login_url(): string {
		$slug = rsssl_get_option( 'change_login_url' );
		if ( ! defined( 'rsssl_pro' ) || ! rsssl_get_option( 'change_login_url_enabled' ) || ! is_string( $slug ) || '' === $slug ) {
			return '';
		}
		return trailingslashit( site_url() ) . $slug;
	}

	/**
	 * XML-RPC turned off altogether.
	 *
	 * @param Site $site This site.
	 * @return Finding[]
	 */
	public function findings( Site $site ): array {
		unset( $site );
		return rsssl_get_option( 'disable_xmlrpc' ) ? array( CommonFindings::xmlrpc_off( 'admin.php?page=really-simple-security', defined( 'rsssl_plugin' ) && CommonFindings::network_active( (string) constant( 'rsssl_plugin' ) ) ) ) : array();
	}
}
