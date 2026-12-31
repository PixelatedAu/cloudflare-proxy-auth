<?php
/**
 * Checks tab: how Cloudflare and this server are set up, and whether that works.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock\Admin;

use Pixelated\OriginLock\Cloudflare\Detector;
use Pixelated\OriginLock\Htaccess;
use Pixelated\OriginLock\KeyManager;
use Pixelated\OriginLock\Probe;
use Pixelated\OriginLock\Settings;

defined( 'ABSPATH' ) || exit;

$pxol_settings  = Settings::all();
$pxol_detection = Detector::last();
$pxol_browser   = Probe::observe( $_SERVER ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Read-only observation.
$pxol_options   = Guide::options();

$pxol_fix = FixPanel::open();
if ( '' !== $pxol_fix ) {
	FixPanel::render( $pxol_fix );
	return;
}

View::security_checks_card();
?>

<div class="pxol-grid">
	<?php View::connection_card(); ?>

	<div class="pxol-card">
		<h2><?php esc_html_e( 'Setup', 'pixelated-origin-lock' ); ?></h2>
		<table class="widefat striped pxol-table"><tbody>
			<tr><th><?php esc_html_e( 'Method', 'pixelated-origin-lock' ); ?></th><td><?php echo esc_html( $pxol_options[ 'method_' . $pxol_settings['method'] ]['title'] ); ?></td></tr>
			<tr><th><?php esc_html_e( 'Blocking location', 'pixelated-origin-lock' ); ?></th><td><?php echo esc_html( $pxol_options[ 'layer_' . $pxol_settings['layer'] ]['title'] ); ?></td></tr>
			<?php if ( Settings::uses_key( (string) $pxol_settings['method'] ) ) : ?>
				<tr><th><?php esc_html_e( 'Key', 'pixelated-origin-lock' ); ?></th><td><?php echo esc_html( KeyManager::has_key() ? $pxol_options[ 'source_' . $pxol_settings['key_source'] ]['title'] : __( 'Not created yet', 'pixelated-origin-lock' ) ); ?></td></tr>
			<?php endif; ?>
			<tr><th><?php esc_html_e( 'Server addresses allowed', 'pixelated-origin-lock' ); ?></th><td><code><?php echo esc_html( implode( ', ', array_merge( array( '127.0.0.1', '::1' ), $pxol_settings['server_ips'] ) ) ); ?></code></td></tr>
			<tr><th><?php esc_html_e( '.htaccess rules', 'pixelated-origin-lock' ); ?></th><td>
				<?php
				$pxol_updated = Htaccess::status()['has_block'] ? Htaccess::last_updated( (string) file_get_contents( Htaccess::path() ) ) : ''; // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Local file.
				if ( ! Htaccess::status()['has_block'] ) {
					esc_html_e( 'None', 'pixelated-origin-lock' );
				} elseif ( '' !== $pxol_updated ) {
					/* translators: %s: ISO 8601 date and time */
					echo esc_html( sprintf( __( 'In place (last updated %s)', 'pixelated-origin-lock' ), $pxol_updated ) );
				} else {
					esc_html_e( 'In place', 'pixelated-origin-lock' );
				}
				?>
			</td></tr>
		</tbody></table>
		<p><a href="<?php echo esc_url( Admin::url( Admin::PAGE_SETTINGS ) ); ?>"><?php esc_html_e( 'Change it in Settings', 'pixelated-origin-lock' ); ?></a></p>
	</div>

	<div class="pxol-card">
		<h2><?php esc_html_e( 'What the checks found', 'pixelated-origin-lock' ); ?></h2>
		<?php View::detection_summary( $pxol_detection ); ?>
		<p><?php View::check_now_button(); ?></p>
	</div>

	<div class="pxol-card">
		<h2><?php esc_html_e( 'Your request right now', 'pixelated-origin-lock' ); ?></h2>
		<p class="description"><?php esc_html_e( 'This is how your own visit to this page reached the server.', 'pixelated-origin-lock' ); ?></p>
		<table class="widefat striped pxol-table"><tbody>
			<tr><th><?php esc_html_e( 'Came through Cloudflare®', 'pixelated-origin-lock' ); ?></th><td><?php echo esc_html( View::yes_no( $pxol_browser['via_cloudflare'] ) ); ?></td></tr>
			<tr><th><?php esc_html_e( 'Connecting address', 'pixelated-origin-lock' ); ?></th><td><code><?php echo esc_html( $pxol_browser['remote_addr'] ); ?></code> <?php echo $pxol_browser['remote_is_cf'] ? esc_html__( '(Cloudflare®)', 'pixelated-origin-lock' ) : ''; ?></td></tr>
			<tr><th><?php esc_html_e( 'Secret header', 'pixelated-origin-lock' ); ?></th><td>
				<?php
				if ( '' !== $pxol_browser['key_slot'] ) {
					esc_html_e( 'Present and valid', 'pixelated-origin-lock' );
				} elseif ( $pxol_browser['header_present'] ) {
					esc_html_e( 'Present, but does not match', 'pixelated-origin-lock' );
				} else {
					esc_html_e( 'Not present', 'pixelated-origin-lock' );
				}
				?>
			</td></tr>
		</tbody></table>
	</div>
</div>

<?php if ( Settings::MODE_ENFORCE === $pxol_settings['mode'] ) : ?>
	<div class="pxol-card pxol-wide">
		<h2><?php esc_html_e( 'Confirm it from outside', 'pixelated-origin-lock' ); ?></h2>
		<?php View::outside_test( $pxol_detection ); ?>
	</div>
<?php endif; ?>
