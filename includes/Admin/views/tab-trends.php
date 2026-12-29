<?php
/**
 * Trends tab: counts and shares over time, each leading to its requests on Activity.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock\Admin;

use Pixelated\OriginLock\Access;
use Pixelated\OriginLock\Cloudflare\Activity;
use Pixelated\OriginLock\Cloudflare\BlockExplainer;
use Pixelated\OriginLock\Cloudflare\RuleContext;

defined( 'ABSPATH' ) || exit;

$pxol_snapshot = Activity::available() ? Activity::refresh_if_stale() : null;
if ( ! Dashboard::available( $pxol_snapshot ) ) {
	Dashboard::days_chart();
	return;
}
$pxol_manager = Access::current_user_can();
$pxol_share   = static fn( int $part, int $whole ): string => ColumnChart::share_bar( $part, $whole );
$pxol_events  = (array) ( $pxol_snapshot['events'] ?? array() );
$pxol_summary = Activity::summary( $pxol_events );
$pxol_total   = $pxol_summary['weight'];
$pxol_sources = $pxol_summary['sampled'] ? Activity::summary( $pxol_events, PHP_INT_MAX )['sources'] : array();
$pxol_kinds   = BlockExplainer::kinds();

Dashboard::tiles( $pxol_snapshot );
?>
<div class="pxol-chart-row<?php echo $pxol_sources ? ' has-pie' : ''; ?>">
<?php Dashboard::days_chart(); ?>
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
</div>

<div class="pxol-card pxol-wide">
	<h2 id="pxol-heat-title"><?php esc_html_e( 'Requests stopped by hour, last 7 days', 'pixelated-origin-lock' ); ?></h2>
	<p class="description"><?php esc_html_e( 'Blocked and challenged together; darker means more. Bursts show automated attacks. Choose an hour to see its requests. Cloudflare® lists only a sample of them, so there can be fewer than the count.', 'pixelated-origin-lock' ); ?></p>
	<?php
	ActivityCharts::render_heat( ActivityCharts::heat( $pxol_snapshot ) );
	echo BlocksChart::footnote(); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Escaped in footnote().
	?>
</div>

<?php if ( $pxol_summary['sampled'] ) : ?>
<div class="pxol-card pxol-wide">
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
			'ips'       => array(
				__( 'Top IP addresses', 'pixelated-origin-lock' ),
				__( 'IP address', 'pixelated-origin-lock' ),
				__( 'Which visitors were stopped the most. Many people can share one address, such as a whole office or mobile network. Choose one to see its requests.', 'pixelated-origin-lock' ),
			),
			'agents'    => array(
				__( 'Top browsers and tools', 'pixelated-origin-lock' ),
				__( 'Browser or tool', 'pixelated-origin-lock' ),
				__( 'What the visitors\' programs call themselves (their user agent). Attackers often pretend to be a normal browser. Choose one to see its requests.', 'pixelated-origin-lock' ),
			),
			'rules'     => array(
				__( 'Top rules', 'pixelated-origin-lock' ),
				__( 'Rule or feature', 'pixelated-origin-lock' ),
				__( 'Which Cloudflare® rules stopped the most requests, and what each one protects against. A feature is listed by its own name when it has no separate rules. Choose one to see its requests.', 'pixelated-origin-lock' ),
			),
		);
		foreach ( $pxol_lists as $pxol_list => $pxol_heads ) :
			if ( ! $pxol_summary[ $pxol_list ] || ( 'ips' === $pxol_list && ! Activity::shows_ips() ) ) {
				continue;
			}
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
							} elseif ( 'rules' !== $pxol_list ) {
								View::latest_link( array( substr( $pxol_list, 0, -1 ) => $pxol_row['key'] ), $pxol_row['key'] );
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
</div>
<?php endif; ?>

<?php Dashboard::updated( $pxol_snapshot, $pxol_summary ); ?>
