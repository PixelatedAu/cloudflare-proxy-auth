<?php
/**
 * Cloudflare activity view: what Cloudflare blocked, and Ray ID lookup.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock\Admin;

use Pixelated\OriginLock\Access;
use Pixelated\OriginLock\Cloudflare\Activity;
use Pixelated\OriginLock\Cloudflare\BlockExplainer;
use Pixelated\OriginLock\Cloudflare\DashboardLinks;
use Pixelated\OriginLock\Cloudflare\EventFilter;
use Pixelated\OriginLock\Cloudflare\RuleContext;
use Pixelated\OriginLock\Errors\ErrorCatalog;

defined( 'ABSPATH' ) || exit;

$pxol_ago   = static fn( int $time ) => sprintf(
	/* translators: %s: time since, e.g. "5 mins" */
	__( '%s ago', 'pixelated-origin-lock' ),
	human_time_diff( $time )
);
$pxol_share = static fn( int $part, int $whole ): string => ColumnChart::share_bar( $part, $whole );
// Administrators who do not manage the plugin: read-only, no links into Cloudflare.
$pxol_manager = Access::current_user_can();
$pxol_chart   = static function ( bool $wide = true ): void {
	echo '<div class="pxol-card pxol-chart-card' . ( $wide ? ' pxol-wide' : '' ) . '"><h2 id="pxol-chart-title">' . esc_html__( 'Blocked requests, last 14 days', 'pixelated-origin-lock' ) . '</h2>';
	BlocksChart::render( null, 'pxol-chart-title' );
	echo '</div>';
};
?>
<h1><?php esc_html_e( 'Cloudflare® activity', 'pixelated-origin-lock' ); ?></h1>

<?php if ( ! $pxol_manager ) : ?>
	<div class="notice notice-info inline pxol-managed-by"><p>
		<?php
		/* translators: %s: who manages the plugin, e.g. "Jane Citizen and Editor (role)" */
		echo esc_html( sprintf( __( 'Origin Lock is managed by %s. You can see what was blocked here; ask them about changes to the protection or the Cloudflare® settings.', 'pixelated-origin-lock' ), Access::managers_label() ) );
		?>
	</p></div>
<?php endif; ?>

<?php if ( ! Activity::available() && ! $pxol_manager ) : ?>
	<div class="pxol-card"><p><?php esc_html_e( 'Cloudflare® activity is not available, because Origin Lock is not connected to Cloudflare®.', 'pixelated-origin-lock' ); ?></p></div>
	<?php $pxol_chart(); ?>
	<?php
	return;
endif;
?>

<?php if ( ! Activity::available() ) : ?>
	<div class="pxol-card">
		<p><?php esc_html_e( 'This page shows what Cloudflare® blocked on your site, and why. It reads the Cloudflare® analytics with the plugin\'s API token, so it needs the plugin connected to Cloudflare® (the automatic key, under Settings).', 'pixelated-origin-lock' ); ?></p>
		<p><a class="button button-primary" href="<?php echo esc_url( Admin::url( Admin::PAGE_SETTINGS, array( 'tab' => 'key' ) ) ); ?>"><?php esc_html_e( 'Connect to Cloudflare®', 'pixelated-origin-lock' ); ?></a></p>
	</div>
	<?php
	return;
endif;

$pxol_snapshot = Activity::refresh_if_stale();
$pxol_error    = (string) ( $pxol_snapshot['error'] ?? '' );
$pxol_day      = $pxol_snapshot['day'] ?? null;
$pxol_week     = $pxol_snapshot['week'] ?? null;
$pxol_events   = is_array( $pxol_snapshot['events'] ?? null ) ? $pxol_snapshot['events'] : null;
$pxol_zone     = (string) ( $pxol_snapshot['zone'] ?? '' );

// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only lookup.
$pxol_ray_input = isset( $_GET['ray'] ) ? sanitize_text_field( wp_unslash( $_GET['ray'] ) ) : '';
?>
<p class="description">
	<?php
	/* translators: %s: domain */
	echo esc_html( sprintf( __( 'What Cloudflare® blocked or challenged on %s before it reached this server. Read-only: change rules in the Cloudflare® dashboard.', 'pixelated-origin-lock' ), $pxol_zone ) );
	?>
</p>

<?php
if ( 'no_permission' === $pxol_error ) {
	if ( ! $pxol_manager ) {
		echo '<div class="pxol-card"><p>' . esc_html__( 'Cloudflare® activity is not available, because the Cloudflare® connection is not allowed to read it.', 'pixelated-origin-lock' ) . '</p></div>';
		$pxol_chart();
		return;
	}
	View::error_entry( ErrorCatalog::get( 'cf_analytics_permission', array( 'detail' => (string) $pxol_snapshot['detail'] ) ) );
	echo '<p>';
	View::button( 'pxol_refresh_activity', __( 'Refresh now', 'pixelated-origin-lock' ) );
	echo '</p>';
	return;
}
if ( '' !== $pxol_error ) {
	echo '<div class="notice notice-warning inline"><p>';
	echo esc_html(
		$pxol_day
			/* translators: %s: time since */
			? sprintf( __( 'Cloudflare® could not be asked just now, so these numbers are from %s. The plugin tries again in a few minutes.', 'pixelated-origin-lock' ), $pxol_ago( (int) $pxol_snapshot['fetched'] ) )
			: __( 'Cloudflare® could not be asked just now. The plugin tries again in a few minutes.', 'pixelated-origin-lock' )
	);
	echo '</p><p class="pxol-small">' . esc_html( (string) $pxol_snapshot['detail'] ) . '</p></div>';
}
?>

<?php if ( $pxol_day && $pxol_week ) : ?>
<div class="pxol-stats pxol-thirds">
	<div class="pxol-card pxol-stat">
		<span><?php esc_html_e( 'Blocked, last 24 hours', 'pixelated-origin-lock' ); ?></span>
		<strong><?php echo esc_html( number_format_i18n( (int) $pxol_day['blocked'] ) ); ?></strong>
	</div>
	<div class="pxol-card pxol-stat">
		<span><?php esc_html_e( 'Challenged, last 24 hours', 'pixelated-origin-lock' ); ?></span>
		<strong><?php echo esc_html( number_format_i18n( (int) $pxol_day['challenged'] ) ); ?></strong>
	</div>
	<div class="pxol-card pxol-stat">
		<span><?php esc_html_e( 'Blocked, last 7 days', 'pixelated-origin-lock' ); ?></span>
		<strong><?php echo esc_html( number_format_i18n( (int) $pxol_week['blocked'] ) ); ?></strong>
		<?php /* translators: %s: number of requests */ ?>
		<span><?php echo esc_html( sprintf( __( 'of %s requests', 'pixelated-origin-lock' ), number_format_i18n( (int) $pxol_week['total'] ) ) ); ?></span>
	</div>
</div>
<?php endif; ?>

<div class="pxol-thirds pxol-chart-row">
	<?php if ( $pxol_week && (int) $pxol_week['total'] > 0 ) : ?>
	<div class="pxol-card">
		<h2 id="pxol-traffic-title"><?php esc_html_e( 'All requests, last 7 days', 'pixelated-origin-lock' ); ?></h2>
		<?php ColumnChart::pie( ActivityCharts::traffic_parts( $pxol_week ), 'pxol-traffic-title' ); ?>
	</div>
	<?php endif; ?>
	<?php $pxol_chart( false ); ?>
	<?php
	$pxol_daily = ActivityCharts::daily_actions();
	if ( $pxol_daily ) {
		echo '<div class="pxol-card pxol-chart-card"><h2 id="pxol-daily-title">' . esc_html__( 'Blocked and challenged by Cloudflare®, last 14 days', 'pixelated-origin-lock' ) . '</h2>';
		ColumnChart::render( $pxol_daily + array( 'labelled_by' => 'pxol-daily-title' ) );
		echo '<p class="description">' . esc_html__( 'A challenge asks the visitor\'s browser to prove it is not a bot; people usually pass without noticing.', 'pixelated-origin-lock' ) . '</p>';
		echo '</div>';
	}
	?>
</div>

<?php
$pxol_summary = Activity::summary( $pxol_events ?? array() );
$pxol_total   = $pxol_summary['weight'];
$pxol_sources = $pxol_summary['sampled'] ? Activity::summary( $pxol_events, PHP_INT_MAX )['sources'] : array();
?>
<div class="pxol-thirds pxol-ray-row">
<?php if ( $pxol_sources ) : ?>
<div class="pxol-card">
	<h2 id="pxol-features-title"><?php esc_html_e( 'Which Cloudflare® features stopped requests, last 7 days', 'pixelated-origin-lock' ); ?></h2>
	<?php ColumnChart::pie( ActivityCharts::feature_parts( $pxol_sources ), 'pxol-features-title', 'pxol-features' ); ?>
	<p><button type="button" class="button-link" popovertarget="pxol-features"><?php esc_html_e( 'Show the breakdown', 'pixelated-origin-lock' ); ?></button></p>
</div>
<div class="pxol-features" id="pxol-features" popover role="dialog" aria-labelledby="pxol-features-heading">
	<div class="pxol-scroll-head">
		<h2 id="pxol-features-heading"><?php esc_html_e( 'Which Cloudflare® features stopped requests', 'pixelated-origin-lock' ); ?></h2>
		<?php CsvExport::form( 'sources', __( 'Which Cloudflare® features stopped requests', 'pixelated-origin-lock' ) ); ?>
		<button type="button" class="pxol-icon-button" popovertarget="pxol-features" popovertargetaction="hide" aria-label="<?php esc_attr_e( 'Close', 'pixelated-origin-lock' ); ?>"><span class="dashicons dashicons-no-alt" aria-hidden="true"></span></button>
	</div>
	<p class="description"><?php esc_html_e( 'Each protection in your Cloudflare® account that blocked or challenged requests in the last 7 days. Choose one to see its requests.', 'pixelated-origin-lock' ); ?></p>
	<div class="pxol-scroll" role="region" tabindex="0" aria-labelledby="pxol-features-heading">
	<table class="widefat striped">
		<thead><tr>
			<th><?php esc_html_e( 'Feature', 'pixelated-origin-lock' ); ?></th>
			<th class="pxol-num"><?php esc_html_e( 'Blocked', 'pixelated-origin-lock' ); ?></th>
			<th class="pxol-num"><?php esc_html_e( 'Challenged', 'pixelated-origin-lock' ); ?></th>
			<th class="pxol-share-col"><?php esc_html_e( 'Share', 'pixelated-origin-lock' ); ?></th>
		</tr></thead>
		<tbody>
		<?php foreach ( $pxol_sources as $pxol_row ) : ?>
			<tr>
				<td>
					<?php View::latest_link( array( 'feature' => $pxol_row['source'] ), $pxol_row['key'] ); ?>
					<span class="pxol-rule-note"><?php echo esc_html( RuleContext::of( '', $pxol_row['source'] )['text'] ); ?></span>
				</td>
				<td class="pxol-num"><?php echo esc_html( number_format_i18n( $pxol_row['weight'] - $pxol_row['challenged'] ) ); ?></td>
				<td class="pxol-num"><?php echo esc_html( number_format_i18n( $pxol_row['challenged'] ) ); ?></td>
				<td class="pxol-share-col"><?php echo $pxol_share( $pxol_row['weight'], $pxol_total ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Escaped in share_bar(). ?></td>
			</tr>
		<?php endforeach; ?>
		</tbody>
	</table>
	</div>
</div>
<?php endif; ?>
<div class="pxol-card <?php echo $pxol_sources ? 'pxol-two-thirds' : 'pxol-all-thirds'; ?>" id="pxol-ray">
	<h2><?php esc_html_e( 'Why was this blocked?', 'pixelated-origin-lock' ); ?></h2>
	<p><?php esc_html_e( 'When someone sees the Cloudflare® "Sorry, you have been blocked" page, it shows a Ray ID™ at the bottom. Paste it here to see what blocked them and what to do about it.', 'pixelated-origin-lock' ); ?></p>
	<form method="get" class="pxol-ray-form" data-pxol-nonce="<?php echo esc_attr( wp_create_nonce( 'pxol_lookup_ray' ) ); ?>" action="<?php echo esc_url( admin_url( 'admin.php' ) ); ?>#pxol-ray">
		<input type="hidden" name="page" value="<?php echo esc_attr( Admin::PAGE_ACTIVITY ); ?>">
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
echo '<div class="pxol-card pxol-wide pxol-chart-card"><h2 id="pxol-hourly-title">' . esc_html__( 'Blocked requests by hour, last 7 days', 'pixelated-origin-lock' ) . '</h2>';
echo '<p class="description">' . esc_html__( 'Bursts show automated attacks; hover over an hour for its numbers.', 'pixelated-origin-lock' ) . '</p>';
if ( ColumnChart::render( ActivityCharts::hourly( $pxol_snapshot ) + array( 'labelled_by' => 'pxol-hourly-title' ) ) ) {
	echo BlocksChart::footnote(); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Escaped in footnote().
}
echo '</div>';
?>

<?php
if ( null === $pxol_events ) {
	return;
}
$pxol_kinds = BlockExplainer::kinds();
?>
<div class="pxol-card pxol-wide">
	<?php if ( ! $pxol_summary['sampled'] ) : ?>
		<h2><?php esc_html_e( 'What was stopped in the last 7 days', 'pixelated-origin-lock' ); ?></h2>
		<p><?php esc_html_e( 'Cloudflare® Security Events has no blocked or challenged requests for this domain in the last 7 days.', 'pixelated-origin-lock' ); ?></p>
	<?php else : ?>
		<?php ScrollTable::open( 'pxol-kinds', __( 'What was stopped in the last 7 days', 'pixelated-origin-lock' ), 'h2', false, __( 'Stopped means blocked or challenged. Every stopped request, sorted by what it was after. Choose a kind to see its requests.', 'pixelated-origin-lock' ), 'kinds' ); ?>
		<table class="widefat striped">
			<thead><tr>
				<th><?php esc_html_e( 'Kind', 'pixelated-origin-lock' ); ?></th>
				<th class="pxol-share-col"><?php esc_html_e( 'Share', 'pixelated-origin-lock' ); ?></th>
				<th><?php esc_html_e( 'What it means', 'pixelated-origin-lock' ); ?></th>
			</tr></thead>
			<tbody>
			<?php foreach ( $pxol_summary['kinds'] as $pxol_kind => $pxol_weight ) : ?>
				<?php
				if ( ! $pxol_weight ) {
					continue;
				}
				?>
				<tr>
					<td><?php View::latest_link( array( 'kind' => $pxol_kind ), $pxol_kinds[ $pxol_kind ]['label'] ); ?></td>
					<td class="pxol-share-col"><?php echo $pxol_share( $pxol_weight, $pxol_total ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Escaped in share_bar(). ?></td>
					<td><?php echo esc_html( $pxol_kinds[ $pxol_kind ]['meaning'] ); ?></td>
				</tr>
			<?php endforeach; ?>
			</tbody>
		</table>
		<?php ScrollTable::close(); ?>

		<div class="pxol-grid pxol-top-lists">
			<?php
			$pxol_lists = array(
				'paths'     => array(
					__( 'Top paths', 'pixelated-origin-lock' ),
					__( 'Path', 'pixelated-origin-lock' ),
					__( 'Which pages and files the stopped requests asked for. A path is the part of a web address after your domain name. Choose one to see its requests.', 'pixelated-origin-lock' ),
				),
				'countries' => array(
					__( 'Top countries', 'pixelated-origin-lock' ),
					__( 'Country', 'pixelated-origin-lock' ),
					__( 'Where the stopped requests came from, going by their IP address. Attackers often use servers in other countries. Choose one to see its requests.', 'pixelated-origin-lock' ),
				),
				'rules'     => array(
					__( 'Top rules', 'pixelated-origin-lock' ),
					__( 'Rule or feature', 'pixelated-origin-lock' ),
					__( 'Which Cloudflare® rules stopped the most requests, and what each one protects against. A feature is listed by its own name when it has no separate rules. Choose one to see its requests.', 'pixelated-origin-lock' ),
				),
			);
			foreach ( $pxol_lists as $pxol_list => $pxol_heads ) :
				?>
				<?php ScrollTable::open( 'pxol-list-' . $pxol_list, $pxol_heads[0], 'h3', 'rules' !== $pxol_list, $pxol_heads[2], $pxol_list ); ?>
					<table class="widefat striped">
						<thead><tr><th><?php echo esc_html( $pxol_heads[1] ); ?></th><th class="pxol-share-col"><?php esc_html_e( 'Share', 'pixelated-origin-lock' ); ?></th></tr></thead>
						<tbody>
						<?php foreach ( $pxol_summary[ $pxol_list ] as $pxol_row ) : ?>
							<tr>
								<td>
								<?php
								if ( 'paths' === $pxol_list ) {
									View::latest_link( array( 'path' => $pxol_row['key'] ), $pxol_row['key'], true );
									echo '<br><span class="pxol-small">' . esc_html( BlockExplainer::part_label( BlockExplainer::part( $pxol_row['key'] ) ) ) . '</span>';
								} elseif ( 'countries' === $pxol_list ) {
									View::latest_link( array( 'country' => $pxol_row['key'] ), Activity::country_name( $pxol_row['key'] ) );
								} else {
									View::rule( $pxol_row['key'], RuleContext::of( $pxol_row['key'], $pxol_row['source'] ), $pxol_manager );
								}
								?>
								</td>
								<td class="pxol-share-col"><?php echo $pxol_share( $pxol_row['weight'], $pxol_total ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Escaped in share_bar(). ?></td>
							</tr>
						<?php endforeach; ?>
						</tbody>
					</table>
				<?php ScrollTable::close(); ?>
			<?php endforeach; ?>
		</div>

		<?php
		LatestTable::render(
			$pxol_summary['repeats'],
			absint( wp_unslash( $_GET['latest'] ?? 1 ) ), // phpcs:ignore WordPress.Security.NonceVerification.Recommended, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Page number for display; absint().
			EventFilter::from_query(),
			$pxol_ago
		);
		?>
	<?php endif; ?>

	<p class="description">
		<?php
		$pxol_note = $pxol_summary['sampled'] && $pxol_summary['weight'] > $pxol_summary['sampled']
			/* translators: %d: number of events */
			? sprintf( __( 'Shares are estimated from %d sampled Cloudflare® Security Events; the counts at the top are exact.', 'pixelated-origin-lock' ), $pxol_summary['sampled'] )
			/* translators: %d: number of events */
			: sprintf( __( 'Based on %d Cloudflare® Security Events; the counts at the top are exact.', 'pixelated-origin-lock' ), $pxol_summary['sampled'] );
		/* translators: %s: time since */
		echo esc_html( $pxol_note . ' ' . sprintf( __( 'Updated %s.', 'pixelated-origin-lock' ), $pxol_ago( (int) $pxol_snapshot['fetched'] ) ) );
		?>
	</p>
	<?php if ( $pxol_manager ) : ?>
	<div class="pxol-action-row">
		<?php View::button( 'pxol_refresh_activity', __( 'Refresh now', 'pixelated-origin-lock' ) ); ?>
		<?php echo DashboardLinks::html( DashboardLinks::SECURITY_EVENTS, __( 'Security Events in Cloudflare®', 'pixelated-origin-lock' ) ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Escaped in html(). ?>
	</div>
	<?php endif; ?>
</div>
