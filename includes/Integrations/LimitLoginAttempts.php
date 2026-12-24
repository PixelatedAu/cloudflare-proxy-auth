<?php
/**
 * Limit Login Attempts Reloaded integration.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock\Integrations;

/**
 * Limit Login Attempts Reloaded (checked against 3.4.14).
 */
final class LimitLoginAttempts extends Integration {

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
		return 'limit-login-attempts-reloaded';
	}

	/**
	 * Name.
	 */
	public function name(): string {
		return 'Limit Login Attempts Reloaded';
	}

	/**
	 * Whether it is running.
	 */
	public function active(): bool {
		return defined( 'LLA_PLUGIN_FILE' ) && class_exists( 'LLAR\Core\IpAddressResolver' );
	}

	/**
	 * It has no version constant.
	 */
	public function version(): string {
		$data = get_file_data( (string) constant( 'LLA_PLUGIN_FILE' ), array( 'version' => 'Version' ) );
		return (string) $data['version'];
	}

	/**
	 * REMOTE_ADDR, unless trusted IP origins are set.
	 */
	public function visitor_address(): ?string {
		$ip = ( new \LLAR\Core\IpAddressResolver() )->get_address();
		return is_string( $ip ) ? $ip : null;
	}

	/**
	 * Its own setting.
	 */
	public function address_fix(): ?Fix {
		$network = CommonFindings::network_active( plugin_basename( (string) constant( 'LLA_PLUGIN_FILE' ) ) );
		$parent  = $network ? 'settings.php' : ( get_option( 'limit_login_show_top_level_menu_item', true ) ? 'admin.php' : 'options-general.php' );
		return new Fix(
			__( 'In its settings, add HTTP_CF_CONNECTING_IP at the start of "Trusted IP Origins".', 'pixelated-origin-lock' ),
			$parent . '?page=limit-login-attempts&tab=settings',
			__( 'Open its settings', 'pixelated-origin-lock' ),
			$network
		);
	}
}
