<?php
/**
 * WordPress's automatic updates for this plugin.
 *
 * When only chosen people may manage Origin Lock, other administrators
 * cannot update it, so turning on automatic updates keeps fixes arriving
 * while none of those people are around. Automatic updates run in the
 * background, not as a person, so the restriction does not block them.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock;

use Pixelated\OriginLock\Errors\OriginLockException;

/**
 * Reads and changes whether Origin Lock updates itself.
 */
final class AutoUpdates {

	/**
	 * WordPress's list of plugins that update automatically.
	 */
	public const OPTION = 'auto_update_plugins';

	/**
	 * Whether this site allows automatic updates for plugins at all (a host
	 * or a wp-config.php setting can turn them off).
	 */
	public static function available(): bool {
		if ( ! function_exists( 'wp_is_auto_update_enabled_for_type' ) ) {
			require_once ABSPATH . 'wp-admin/includes/update.php';
		}
		return wp_is_auto_update_enabled_for_type( 'plugin' );
	}

	/**
	 * Whether automatic updates are on for Origin Lock.
	 */
	public static function enabled(): bool {
		return in_array( plugin_basename( PLUGIN_FILE ), (array) get_site_option( self::OPTION, array() ), true );
	}

	/**
	 * Turn automatic updates for Origin Lock on or off.
	 *
	 * @param bool $on Whether to update automatically.
	 * @throws OriginLockException When the site does not allow automatic plugin updates.
	 */
	public static function set( bool $on ): void {
		if ( ! self::available() ) {
			throw new OriginLockException( 'auto_updates_unavailable' );
		}
		$file = plugin_basename( PLUGIN_FILE );
		$list = array_values( array_diff( (array) get_site_option( self::OPTION, array() ), array( $file ) ) );
		if ( $on ) {
			$list[] = $file;
		}
		update_site_option( self::OPTION, $list );
		Logger::log(
			Logger::INFO,
			Logger::CH_SYSTEM,
			$on ? 'Automatic updates turned on for Origin Lock.' : 'Automatic updates turned off for Origin Lock.',
			array( 'by' => wp_get_current_user()->user_login )
		);
	}
}
