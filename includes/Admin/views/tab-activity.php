<?php
/**
 * Activity tab: look up a Ray ID, and the latest requests Cloudflare stopped.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock\Admin;

use Pixelated\OriginLock\Access;
use Pixelated\OriginLock\Cloudflare\Activity;
use Pixelated\OriginLock\Cloudflare\DashboardLinks;
use Pixelated\OriginLock\Cloudflare\EventFilter;

defined( 'ABSPATH' ) || exit;

$pxol_snapshot = Activity::available() ? Activity::refresh_if_stale() : null;
if ( ! Dashboard::available( $pxol_snapshot ) ) {
	LoginsTable::render();
	return;
}
$pxol_stopped = Activity::stopped_events( Activity::history() );

// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only lookup.
$pxol_ray_input = isset( $_GET['ray'] ) ? sanitize_text_field( wp_unslash( $_GET['ray'] ) ) : '';
?>
<div class="pxol-card pxol-wide" id="pxol-ray">
	<h2><?php esc_html_e( 'Why was this blocked?', 'pixelated-origin-lock' ); ?></h2>
	<p><?php esc_html_e( 'When someone sees the Cloudflare® "Sorry, you have been blocked" page, it shows a Ray ID™ at the bottom. Paste it here to see what blocked them and what to do about it.', 'pixelated-origin-lock' ); ?></p>
	<form method="get" class="pxol-ray-form" data-pxol-nonce="<?php echo esc_attr( wp_create_nonce( 'pxol_lookup_ray' ) ); ?>" action="<?php echo esc_url( admin_url( 'admin.php' ) ); ?>#pxol-ray">
		<input type="hidden" name="page" value="<?php echo esc_attr( Access::current_user_can() ? Admin::PAGE_DASHBOARD : Admin::PAGE_ACTIVITY ); ?>">
		<input type="hidden" name="tab" value="<?php echo esc_attr( Dashboard::ACTIVITY ); ?>">
		<label class="screen-reader-text" for="pxol-ray-input"><?php esc_html_e( 'Ray ID™', 'pixelated-origin-lock' ); ?></label>
		<input type="text" id="pxol-ray-input" name="ray" class="regular-text" value="<?php echo esc_attr( $pxol_ray_input ); ?>" placeholder="<?php esc_attr_e( 'e.g. 8f2a1b3c4d5e6f70-SYD', 'pixelated-origin-lock' ); ?>" autocomplete="off" spellcheck="false">
		<?php submit_button( __( 'Look up', 'pixelated-origin-lock' ), 'secondary', '', false ); ?>
	</form>
	<?php
	if ( '' !== $pxol_ray_input ) {
		View::ray_result( $pxol_ray_input );
	}
	?>
</div>

<dialog class="pxol-ray-dialog" aria-labelledby="pxol-ray-dialog-title">
	<div class="pxol-ray-dialog-head">
		<h2 id="pxol-ray-dialog-title"><?php esc_html_e( 'Why was this blocked?', 'pixelated-origin-lock' ); ?></h2>
		<div class="pxol-ray-dialog-nav" hidden>
			<button type="button" class="button pxol-ray-prev" aria-label="<?php esc_attr_e( 'Newer block', 'pixelated-origin-lock' ); ?>"><span class="dashicons dashicons-arrow-left-alt2" aria-hidden="true"></span></button>
			<span class="pxol-ray-position" aria-live="polite"></span>
			<button type="button" class="button pxol-ray-next" aria-label="<?php esc_attr_e( 'Older block', 'pixelated-origin-lock' ); ?>"><span class="dashicons dashicons-arrow-right-alt2" aria-hidden="true"></span></button>
		</div>
		<button type="button" class="pxol-ray-close" aria-label="<?php esc_attr_e( 'Close', 'pixelated-origin-lock' ); ?>"><span class="dashicons dashicons-no-alt" aria-hidden="true"></span></button>
	</div>
	<div class="pxol-ray-dialog-body" aria-live="polite"></div>
</dialog>

<?php
if ( ! isset( $pxol_snapshot['events'] ) ) {
	LoginsTable::render();
	return;
}
?>
<?php if ( ! $pxol_stopped ) : ?>
	<div class="pxol-card pxol-wide">
		<h2><?php esc_html_e( 'Latest', 'pixelated-origin-lock' ); ?></h2>
		<p><?php esc_html_e( 'Cloudflare® Security Events has listed no blocked or challenged requests for this domain.', 'pixelated-origin-lock' ); ?></p>
	</div>
<?php else : ?>
	<?php
	NotableCard::render( isset( $_GET[ NotableCard::RULE_PARAM ] ) ? sanitize_key( wp_unslash( $_GET[ NotableCard::RULE_PARAM ] ) ) : '' ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only.
	LatestTable::section(
		$pxol_stopped,
		absint( wp_unslash( $_GET['latest'] ?? 1 ) ), // phpcs:ignore WordPress.Security.NonceVerification.Recommended, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Page number for display; absint().
		EventFilter::from_query()
	);
	?>
<?php endif; ?>

<?php LoginsTable::render(); ?>
<?php Dashboard::updated( $pxol_snapshot, Activity::summary( $pxol_stopped ), ! $pxol_stopped ); ?>
