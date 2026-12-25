<?php
/**
 * Help tab: what to do when locked out, and what changed in each release.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock\Admin;

defined( 'ABSPATH' ) || exit;
?>
<div class="pxol-card pxol-wide">
	<h2><?php esc_html_e( 'If you ever get locked out', 'pixelated-origin-lock' ); ?></h2>
	<ol>
		<li><?php esc_html_e( 'Add this line to wp-config.php (above "That\'s all, stop editing"):', 'pixelated-origin-lock' ); ?> <code>define( 'PXOL_EMERGENCY_DISABLE', true );</code></li>
		<li><?php esc_html_e( 'If .htaccess blocking was on, also delete everything from "# BEGIN force all traffic through Cloudflare" to "# END force all traffic through Cloudflare" in .htaccess, including those two lines, using FTP or your host\'s file manager.', 'pixelated-origin-lock' ); ?></li>
		<li><?php esc_html_e( 'With WP-CLI you can run:', 'pixelated-origin-lock' ); ?> <code>wp origin-lock off</code></li>
	</ol>
</div>

<?php View::changelog_card(); ?>
