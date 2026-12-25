<?php
/**
 * Dashboard view: the title and tabs; each tab has its own file.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock\Admin;

use Pixelated\OriginLock\Access;

defined( 'ABSPATH' ) || exit;
?>
<h1><?php esc_html_e( 'Origin Lock for Cloudflare®', 'pixelated-origin-lock' ); ?></h1>

<?php if ( ! Access::current_user_can() ) : ?>
	<div class="notice notice-info inline pxol-managed-by"><p>
		<?php
		/* translators: %s: who manages the plugin, e.g. "Jane Citizen and Editor (role)" */
		echo esc_html( sprintf( __( 'Origin Lock is managed by %s. You can see what was blocked here; ask them about changes to the protection or the Cloudflare® settings.', 'pixelated-origin-lock' ), Access::managers_label() ) );
		?>
	</p></div>
<?php endif; ?>

<?php
Dashboard::nav();
require __DIR__ . '/tab-' . Dashboard::tab() . '.php'; // One of Dashboard::tabs().
