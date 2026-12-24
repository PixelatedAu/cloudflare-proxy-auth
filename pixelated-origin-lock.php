<?php
/**
 * Plugin Name:       Pixelated Origin Lock for Cloudflare®
 * Plugin URI:        https://github.com/PixelatedAu/cloudflare-proxy-auth
 * Description:       Only allow requests that come through Cloudflare®. Everything else gets a 403, using a secret header or the Cloudflare® IP ranges, enforced by WordPress or by .htaccess.
 * Version:           0.10.0
 * Requires at least: 6.5
 * Requires PHP:      8.1
 * Author:            Pixelated
 * Author URI:        https://pixelated.com.au
 * License:           GPL-3.0-or-later
 * License URI:       https://www.gnu.org/licenses/gpl-3.0.html
 * Text Domain:       pixelated-origin-lock
 *
 * Copyright (C) 2026 Pixelated (https://pixelated.com.au), Australian Business Number (ABN) 63 404 386 031.
 *
 * This program is free software: you can redistribute it and/or modify it
 * under the terms of the GNU General Public License as published by the
 * Free Software Foundation, either version 3 of the License, or (at your
 * option) any later version.
 *
 * This program is distributed in the hope that it will be useful, but
 * WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU General
 * Public License for more details.
 *
 * You should have received a copy of the GNU General Public License along
 * with this program. If not, see <https://www.gnu.org/licenses/>.
 *
 * @package   Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock;

defined( 'ABSPATH' ) || exit;

const VERSION     = '0.10.0';
const PLUGIN_FILE = __FILE__;
const SLUG        = 'pixelated-origin-lock';

spl_autoload_register(
	static function ( $class_name ) {
		$prefix = __NAMESPACE__ . '\\';
		if ( 0 !== strpos( $class_name, $prefix ) ) {
			return;
		}
		$relative = str_replace( '\\', '/', substr( $class_name, strlen( $prefix ) ) );
		$file     = __DIR__ . '/includes/' . $relative . '.php';
		if ( is_readable( $file ) ) {
			require $file;
		}
	}
);

register_activation_hook( __FILE__, array( Lifecycle::class, 'activate' ) );
register_deactivation_hook( __FILE__, array( Lifecycle::class, 'deactivate' ) );

// uninstall.php loads this file only for the classes.
if ( ! defined( 'WP_UNINSTALL_PLUGIN' ) ) {
	Plugin::boot();
}
