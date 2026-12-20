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

<div class="pxol-card pxol-wide" id="pxol-ray">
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
$pxol_summary = Activity::summary( $pxol_events );
$pxol_total   = $pxol_summary['weight'];
$pxol_kinds   = BlockExplainer::kinds();
?>
<div class="pxol-card pxol-wide">
	<?php if ( ! $pxol_summary['sampled'] ) : ?>
		<h2><?php esc_html_e( 'What was blocked in the last 7 days', 'pixelated-origin-lock' ); ?></h2>
		<p><?php esc_html_e( 'The Cloudflare® security log has no blocked or challenged requests for this domain in the last 7 days.', 'pixelated-origin-lock' ); ?></p>
	<?php else : ?>
		<?php ScrollTable::open( 'pxol-kinds', __( 'What was blocked in the last 7 days', 'pixelated-origin-lock' ), 'h2', false ); ?>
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
					<td><?php echo esc_html( $pxol_kinds[ $pxol_kind ]['label'] ); ?></td>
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
				'sources'   => array( __( 'Which Cloudflare® features stopped them', 'pixelated-origin-lock' ), __( 'Feature', 'pixelated-origin-lock' ) ),
				'paths'     => array( __( 'Top addresses', 'pixelated-origin-lock' ), __( 'Address', 'pixelated-origin-lock' ) ),
				'countries' => array( __( 'Top countries', 'pixelated-origin-lock' ), __( 'Country', 'pixelated-origin-lock' ) ),
				'rules'     => array( __( 'Top rules', 'pixelated-origin-lock' ), __( 'Rule or feature', 'pixelated-origin-lock' ) ),
			);
			foreach ( $pxol_lists as $pxol_list => $pxol_heads ) :
				?>
				<?php ScrollTable::open( 'pxol-list-' . $pxol_list, $pxol_heads[0] ); ?>
					<table class="widefat striped">
						<thead><tr><th><?php echo esc_html( $pxol_heads[1] ); ?></th><th class="pxol-share-col"><?php esc_html_e( 'Share', 'pixelated-origin-lock' ); ?></th></tr></thead>
						<tbody>
						<?php foreach ( $pxol_summary[ $pxol_list ] as $pxol_row ) : ?>
							<tr>
								<td>
								<?php
								if ( 'paths' === $pxol_list ) {
									echo '<code>' . esc_html( $pxol_row['key'] ) . '</code><br><span class="pxol-small">' . esc_html( BlockExplainer::part_label( BlockExplainer::part( $pxol_row['key'] ) ) ) . '</span>';
								} elseif ( 'countries' === $pxol_list ) {
									echo esc_html( Activity::country_name( $pxol_row['key'] ) );
								} else {
									echo esc_html( $pxol_row['key'] );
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
		// "Latest", 25 rows a page (?latest=N, read-only, so no nonce).
		$pxol_rows   = $pxol_summary['repeats'];
		$pxol_pages  = max( 1, (int) ceil( count( $pxol_rows ) / Activity::LATEST_PER_PAGE ) );
		$pxol_page   = min( $pxol_pages, max( 1, absint( wp_unslash( $_GET['latest'] ?? 1 ) ) ) ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Page number for display; absint().
		$pxol_rows   = array_slice( $pxol_rows, ( $pxol_page - 1 ) * Activity::LATEST_PER_PAGE, Activity::LATEST_PER_PAGE );
		$pxol_paging = static function () use ( $pxol_page, $pxol_pages, $pxol_summary ): void {
			if ( $pxol_pages < 2 ) {
				return;
			}
			$first = ( $pxol_page - 1 ) * Activity::LATEST_PER_PAGE + 1;
			echo '<div class="tablenav pxol-latest-nav"><div class="tablenav-pages">';
			echo '<span class="displaying-num">' . esc_html(
				sprintf(
					/* translators: 1: first row, 2: last row, 3: number of rows */
					__( '%1$s–%2$s of %3$s', 'pixelated-origin-lock' ),
					number_format_i18n( $first ),
					number_format_i18n( min( $first + Activity::LATEST_PER_PAGE - 1, count( $pxol_summary['repeats'] ) ) ),
					number_format_i18n( count( $pxol_summary['repeats'] ) )
				)
			) . '</span> ';
			echo wp_kses_post(
				(string) paginate_links(
					array(
						'base'      => Admin::url( Admin::PAGE_ACTIVITY, array( 'latest' => '%#%' ) ) . '#pxol-latest',
						'format'    => '',
						'current'   => $pxol_page,
						'total'     => $pxol_pages,
						'prev_text' => __( '‹ Newer', 'pixelated-origin-lock' ),
						'next_text' => __( 'Older ›', 'pixelated-origin-lock' ),
					)
				)
			);
			echo '</div></div>';
		};
	?>
		<h3 id="pxol-latest"><?php esc_html_e( 'Latest', 'pixelated-origin-lock' ); ?></h3>
		<p class="description"><?php esc_html_e( 'Choose a Ray ID™ to see what blocked it. Use the arrows in the window to step through the others. Repeats of the same request, blocked the same way within a few minutes, share a row.', 'pixelated-origin-lock' ); ?></p>
		<table class="widefat striped pxol-latest">
			<thead><tr>
				<th><?php esc_html_e( 'When', 'pixelated-origin-lock' ); ?></th>
				<th><?php esc_html_e( 'Request', 'pixelated-origin-lock' ); ?></th>
				<th><?php esc_html_e( 'What and why', 'pixelated-origin-lock' ); ?></th>
				<th><?php esc_html_e( 'Ray ID™', 'pixelated-origin-lock' ); ?></th>
			</tr></thead>
			<tbody>
			<?php foreach ( $pxol_rows as $pxol_event ) : ?>
				<?php $pxol_count = (int) $pxol_event['count']; ?>
				<tr>
					<td class="pxol-nowrap">
						<?php echo esc_html( $pxol_ago( (int) $pxol_event['time'] ) ); ?>
						<?php if ( $pxol_count > 1 ) : ?>
							<br><span class="pxol-badge pxol-badge-off pxol-repeat">
							<?php
							echo esc_html(
								(int) $pxol_event['time'] - (int) $pxol_event['first'] < MINUTE_IN_SECONDS
									/* translators: %s: number of requests */
									? sprintf( _n( '%s time in a row', '%s times in a row', $pxol_count, 'pixelated-origin-lock' ), number_format_i18n( $pxol_count ) )
									/* translators: 1: number of requests, 2: time span, e.g. "3 mins" */
									: sprintf( _n( '%1$s time in %2$s', '%1$s times in %2$s', $pxol_count, 'pixelated-origin-lock' ), number_format_i18n( $pxol_count ), human_time_diff( (int) $pxol_event['first'], (int) $pxol_event['time'] ) )
							);
							?>
							</span>
						<?php endif; ?>
					</td>
					<td><code><?php echo esc_html( trim( $pxol_event['method'] . ' ' . $pxol_event['path'] ) ); ?></code></td>
					<td>
						<?php echo esc_html( BlockExplainer::action_text( (string) $pxol_event['action'] ) . ': ' . ( '' !== $pxol_event['rule'] ? $pxol_event['rule'] : BlockExplainer::source_name( (string) $pxol_event['source'] ) ) ); ?>
					</td>
					<td class="pxol-nowrap">
						<a class="pxol-ray-link" data-pxol-ray="<?php echo esc_attr( $pxol_event['ray'] ); ?>" data-pxol-rays="<?php echo esc_attr( implode( ' ', $pxol_event['rays'] ) ); ?>" href="<?php echo esc_url( Admin::url( Admin::PAGE_ACTIVITY, array( 'ray' => $pxol_event['ray'] ) ) . '#pxol-ray' ); ?>"><code><?php echo esc_html( $pxol_event['ray'] ); ?></code></a>
						<?php if ( $pxol_count > 1 ) : ?>
							<?php /* translators: %d: number of other Ray IDs */ ?>
							<br><span class="pxol-small"><?php echo esc_html( sprintf( _n( 'and %d more', 'and %d more', $pxol_count - 1, 'pixelated-origin-lock' ), $pxol_count - 1 ) ); ?></span>
						<?php endif; ?>
					</td>
				</tr>
			<?php endforeach; ?>
			</tbody>
		</table>
		<?php $pxol_paging(); ?>
	<?php endif; ?>

	<p class="description">
		<?php
		$pxol_note = $pxol_summary['sampled'] && $pxol_summary['weight'] > $pxol_summary['sampled']
			/* translators: %d: number of events */
			? sprintf( __( 'Shares are estimated from %d events in the Cloudflare® sampled security log; the counts at the top are exact.', 'pixelated-origin-lock' ), $pxol_summary['sampled'] )
			/* translators: %d: number of events */
			: sprintf( __( 'Based on %d events in the Cloudflare® security log; the counts at the top are exact.', 'pixelated-origin-lock' ), $pxol_summary['sampled'] );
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
