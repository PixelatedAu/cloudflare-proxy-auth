<?php
/**
 * Plugin Name:       Pixelated Origin Lock for Cloudflare
 * Plugin URI:        https://github.com/PixelatedAu/cloudflare-proxy-auth
 * Description:       Only allow requests that come through Cloudflare. Everything else gets a 403, using a secret header or Cloudflare's IP ranges, enforced by WordPress or by .htaccess.
 * Version:           0.6.0
 * Requires at least: 6.5
 * Requires PHP:      8.1
 * Author:            Pixelated
 * Author URI:        https://pixelated.com.au
 * License:           GPL-3.0-or-later
 * License URI:       https://www.gnu.org/licenses/gpl-3.0.html
 * Text Domain:       pixelated-origin-lock
 *
 * @package Pixelated\OriginLock
 */

namespace Pixelated\OriginLock;

defined( 'ABSPATH' ) || exit;

// Already loaded, for example from mu-plugins while a copy is also in Plugins: keep the first.
if ( defined( __NAMESPACE__ . '\\VERSION' ) ) {
	return;
}

const VERSION     = '0.6.0';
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
