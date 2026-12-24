<?php
/**
 * Findings several integrations share.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock\Integrations;

/**
 * The same news about different plugins, worded once. Internal: not part of
 * the contract for other plugins.
 */
final class CommonFindings {

	/** Report::build() raises this one when a connected tool relies on XML-RPC. */
	public const XMLRPC_OFF = 'xmlrpc-off';

	/**
	 * The plugin turns XML-RPC off.
	 *
	 * @param string $page    Admin page of the setting, or ''.
	 * @param bool   $network Whether that page is in the network admin.
	 */
	public static function xmlrpc_off( string $page, bool $network = false ): Finding {
		return new Finding(
			self::XMLRPC_OFF,
			Finding::INFO,
			__( 'It turns XML-RPC off', 'pixelated-origin-lock' ),
			__( 'That stops password guessing through xmlrpc.php. It also stops services that rely on it, such as Jetpack.', 'pixelated-origin-lock' ),
			self::leave_it( $page, $network )
		);
	}

	/**
	 * The plugin turns application passwords off.
	 *
	 * @param string $page    Admin page of the setting, or ''.
	 * @param bool   $network Whether that page is in the network admin.
	 */
	public static function application_passwords_off( string $page, bool $network = false ): Finding {
		return new Finding(
			'application-passwords-off',
			Finding::INFO,
			__( 'It turns application passwords off', 'pixelated-origin-lock' ),
			__( 'That is the safer setting. The WordPress mobile app and AI or MCP connections that sign in with an application password cannot connect while it is on.', 'pixelated-origin-lock' ),
			self::leave_it( $page, $network )
		);
	}

	/**
	 * A management tool can log people in.
	 *
	 * @param string $name The tool.
	 */
	public static function one_click_login( string $name ): Finding {
		return new Finding(
			'one-click-login',
			Finding::INFO,
			__( 'Its one-click login opens the WordPress admin', 'pixelated-origin-lock' ),
			/* translators: %s: name of a tool, e.g. ManageWP */
			sprintf( __( 'It skips the WordPress login page, so anyone who can use your %s account or dashboard can get into this site. Protect it with two-factor authentication.', 'pixelated-origin-lock' ), $name )
		);
	}

	/**
	 * Directions for a setting that is fine as it is.
	 *
	 * @param string $page    Admin page of the setting, or ''.
	 * @param bool   $network Whether that page is in the network admin.
	 */
	private static function leave_it( string $page, bool $network ): Fix {
		return new Fix(
			__( 'Leave it as it is unless you use one of them.', 'pixelated-origin-lock' ),
			$page,
			__( 'Open its settings', 'pixelated-origin-lock' ),
			$network
		);
	}

	/**
	 * Whether a plugin is active for a whole multisite network.
	 *
	 * @param string $file Main plugin file, e.g. "example/example.php".
	 */
	public static function network_active( string $file ): bool {
		return is_multisite() && isset( ( (array) get_site_option( 'active_sitewide_plugins', array() ) )[ $file ] );
	}

	/**
	 * Extra directions for plugins whose firewall can run before WordPress,
	 * and so before Origin Lock when it blocks in WordPress.
	 */
	public static function early_firewall_note(): string {
		return Site::current()->uses_htaccess ? '' : ' ' . __( 'Its firewall can run before WordPress. For it to be protected from made-up addresses too, Origin Lock has to block in .htaccess (Settings > Method).', 'pixelated-origin-lock' );
	}
}
