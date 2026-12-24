<?php
/**
 * The dialog shown when someone deactivates the plugin.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock\Admin;

use Pixelated\OriginLock\Access;
use Pixelated\OriginLock\Htaccess;
use Pixelated\OriginLock\Pause;
use Pixelated\OriginLock\Settings;
use const Pixelated\OriginLock\PLUGIN_FILE;

/**
 * When blocking is on and someone clicks "Deactivate", offer to pause the
 * blocking instead (people often deactivate plugins to troubleshoot), or to
 * choose whether the .htaccess rules stay in place while the plugin is off.
 */
final class DeactivateDialog {

	/**
	 * Print the dialog and its script in the Plugins screen footer.
	 */
	public static function render(): void {
		$settings = Settings::all();
		if ( ! Access::current_user_can() || Settings::MODE_ENFORCE !== $settings['mode'] ) {
			return;
		}
		$htaccess = Settings::LAYER_HTACCESS === $settings['layer'] && Htaccess::status()['has_block'];
		$default  = $htaccess ? $settings['on_deactivate'] : Settings::ON_DEACTIVATE_REMOVE;
		?>
		<dialog id="pxol-deactivate" style="max-width:640px;padding:24px;border:1px solid #c3c4c7;border-radius:4px">
			<h2 style="margin-top:0"><?php esc_html_e( 'Deactivate Origin Lock?', 'pixelated-origin-lock' ); ?></h2>

			<?php if ( Pause::active() ) : ?>
				<p><?php echo esc_html( sprintf( /* translators: %s: "until <time>" */ __( 'Blocking is already paused %s.', 'pixelated-origin-lock' ), Pause::until_label() ) ); ?></p>
			<?php else : ?>
				<p><strong><?php esc_html_e( 'Troubleshooting a problem?', 'pixelated-origin-lock' ); ?></strong> <?php esc_html_e( 'You do not need to deactivate the plugin to stop the blocking. Pause it instead: the plugin turns blocking back on by itself when the time is up, and logs what it would have blocked in the meantime.', 'pixelated-origin-lock' ); ?></p>
				<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
					<?php Actions::fields( 'pxol_pause' ); ?>
					<input type="hidden" name="_pxol_return" value="<?php echo esc_attr( admin_url( 'plugins.php' ) ); ?>">
					<label for="pxol-pause-minutes"><?php esc_html_e( 'Pause blocking for', 'pixelated-origin-lock' ); ?></label>
					<select id="pxol-pause-minutes" name="pxol_minutes">
						<?php foreach ( Pause::DURATIONS as $minutes ) : ?>
							<option value="<?php echo esc_attr( (string) $minutes ); ?>" <?php selected( 30, $minutes ); ?>><?php echo esc_html( Pause::label( $minutes ) ); ?></option>
						<?php endforeach; ?>
					</select>
					<button type="submit" class="button button-primary"><?php esc_html_e( 'Pause blocking', 'pixelated-origin-lock' ); ?></button>
				</form>
				<hr style="margin:20px 0">
			<?php endif; ?>

			<p><strong><?php esc_html_e( 'Or deactivate the plugin:', 'pixelated-origin-lock' ); ?></strong></p>
			<?php if ( $htaccess ) : ?>
				<p><label><input type="radio" name="pxol_on_deactivate" value="<?php echo esc_attr( Settings::ON_DEACTIVATE_REMOVE ); ?>" <?php checked( $default, Settings::ON_DEACTIVATE_REMOVE ); ?>> <?php esc_html_e( 'Stop blocking: remove the rules from .htaccess. Anyone can reach the server directly while the plugin is off.', 'pixelated-origin-lock' ); ?></label></p>
				<p><label><input type="radio" name="pxol_on_deactivate" value="<?php echo esc_attr( Settings::ON_DEACTIVATE_KEEP ); ?>" <?php checked( $default, Settings::ON_DEACTIVATE_KEEP ); ?>> <?php esc_html_e( 'Keep blocking: leave the rules in .htaccess. While the plugin is off, the key is not changed, the IP list is not updated, and the wp-config.php emergency switch does not work (to get in, remove the Origin Lock rules from .htaccess).', 'pixelated-origin-lock' ); ?></label></p>
			<?php else : ?>
				<p><?php esc_html_e( 'Blocking happens inside WordPress, so it stops while the plugin is off. Anyone can reach the server directly until you reactivate it.', 'pixelated-origin-lock' ); ?></p>
			<?php endif; ?>

			<p style="margin-bottom:0">
				<button type="button" class="button" id="pxol-deactivate-go"><?php esc_html_e( 'Deactivate', 'pixelated-origin-lock' ); ?></button>
				<button type="button" class="button-link" id="pxol-deactivate-cancel"><?php esc_html_e( 'Cancel', 'pixelated-origin-lock' ); ?></button>
			</p>
		</dialog>
		<script>
		( function () {
			var dialog = document.getElementById( 'pxol-deactivate' );
			var row = document.querySelector( 'tr[data-plugin="<?php echo esc_js( plugin_basename( PLUGIN_FILE ) ); ?>"]' );
			var link = row && row.querySelector( '.deactivate a' );
			if ( ! dialog || ! link || ! dialog.showModal ) {
				return;
			}
			link.addEventListener( 'click', function ( event ) {
				event.preventDefault();
				dialog.showModal();
			} );
			document.getElementById( 'pxol-deactivate-cancel' ).addEventListener( 'click', function () {
				dialog.close();
			} );
			document.getElementById( 'pxol-deactivate-go' ).addEventListener( 'click', function () {
				var choice = dialog.querySelector( 'input[name="pxol_on_deactivate"]:checked' );
				var url = link.href;
				if ( choice ) {
					url += ( url.indexOf( '?' ) === -1 ? '?' : '&' ) + 'pxol_on_deactivate=' + encodeURIComponent( choice.value );
				}
				window.location.href = url;
			} );
		}() );
		</script>
		<?php
	}
}
