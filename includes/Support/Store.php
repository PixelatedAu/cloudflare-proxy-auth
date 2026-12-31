<?php
/**
 * Option storage wrapper.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock\Support;

/**
 * Single place where the plugin reads and writes WordPress options.
 *
 * Multisite is a future phase: when it arrives, network-wide values can be
 * routed to get_site_option() here without touching the rest of the plugin.
 */
final class Store {

	/**
	 * Read an option.
	 *
	 * @param string $name     Option name.
	 * @param mixed  $fallback Value when missing.
	 * @return mixed
	 */
	public static function get( string $name, $fallback = false ) {
		return get_option( $name, $fallback );
	}

	/**
	 * Write an option.
	 *
	 * @param string $name     Option name.
	 * @param mixed  $value    Value.
	 * @param bool   $autoload Whether to autoload it on every request.
	 */
	public static function set( string $name, $value, bool $autoload = false ): void {
		update_option( $name, $value, $autoload );
	}

	/**
	 * Delete an option.
	 *
	 * @param string $name Option name.
	 */
	public static function delete( string $name ): void {
		delete_option( $name );
	}

	/**
	 * Every option the plugin stores (used on uninstall).
	 *
	 * @return string[]
	 */
	public static function all_names(): array {
		return array(
			'pxol_settings',
			'pxol_keys',
			'pxol_cf_token',
			'pxol_ip_ranges',
			'pxol_detection',
			'pxol_htaccess_backup',
			'pxol_notices',
			'pxol_db_version',
			'pxol_state',
			'pxol_version',
			'pxol_activity',
			'pxol_rule_tags', // Only 0.9.1 wrote it.
			'pxol_hidden_checks',
			'pxol_hidden_events',
			'pxol_fixes',
			'pxol_fix_tokens',
		);
	}
}
