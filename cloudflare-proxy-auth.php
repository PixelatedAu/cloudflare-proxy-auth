<?php
/**
 * Plugin Name:       Cloudflare Proxy Auth
 * Description:       Authentication for WordPress sites behind Cloudflare.
 * Version:           0.1.0
 * Requires at least: 6.5
 * Requires PHP:      8.1
 * Author:            Pixelated
 * License:           GPL-3.0-or-later
 * License URI:       https://www.gnu.org/licenses/gpl-3.0.html
 * Text Domain:       cloudflare-proxy-auth
 *
 * @package CloudflareProxyAuth
 */

namespace CloudflareProxyAuth;

defined( 'ABSPATH' ) || exit;

const VERSION     = '0.1.0';
const PLUGIN_FILE = __FILE__;
