<?php
/**
 * Logs view.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock\Admin;

use Pixelated\OriginLock\Logger;
use Pixelated\OriginLock\Settings;

defined( 'ABSPATH' ) || exit;

// phpcs:disable WordPress.Security.NonceVerification.Recommended -- Read-only filters.
$pxol_filter = array(
	'level'    => isset( $_GET['level'] ) ? sanitize_key( wp_unslash( $_GET['level'] ) ) : '',
	'channel'  => isset( $_GET['channel'] ) ? sanitize_key( wp_unslash( $_GET['channel'] ) ) : '',
	'search'   => isset( $_GET['s'] ) ? sanitize_text_field( wp_unslash( $_GET['s'] ) ) : '',
	'page'     => isset( $_GET['paged'] ) ? max( 1, absint( $_GET['paged'] ) ) : 1,
	'per_page' => 50,
);
// phpcs:enable
$pxol_result = Logger::query( $pxol_filter );
$pxol_pages  = (int) ceil( $pxol_result['total'] / $pxol_filter['per_page'] );
?>
<h1><?php esc_html_e( 'Origin Lock logs', 'pixelated-origin-lock' ); ?></h1>
<p>
	<?php
	echo esc_html(
		sprintf(
			/* translators: 1: number of entries, 2: days */
			__( '%1$d entries. Entries older than %2$d days are deleted automatically (change this under Settings > Logging).', 'pixelated-origin-lock' ),
			$pxol_result['total'],
			(int) Settings::get( 'log_retention_days' )
		)
	);
	?>
</p>

<form method="get" class="pxol-filters">
	<input type="hidden" name="page" value="<?php echo esc_attr( Admin::PAGE_LOGS ); ?>">
	<select name="level">
		<option value=""><?php esc_html_e( 'All levels', 'pixelated-origin-lock' ); ?></option>
		<?php foreach ( Logger::levels() as $pxol_level ) : ?>
			<option value="<?php echo esc_attr( $pxol_level ); ?>" <?php selected( $pxol_filter['level'], $pxol_level ); ?>><?php echo esc_html( ucfirst( $pxol_level ) ); ?></option>
		<?php endforeach; ?>
	</select>
	<select name="channel">
		<option value=""><?php esc_html_e( 'All areas', 'pixelated-origin-lock' ); ?></option>
		<?php foreach ( Logger::channels() as $pxol_channel => $pxol_label ) : ?>
			<option value="<?php echo esc_attr( $pxol_channel ); ?>" <?php selected( $pxol_filter['channel'], $pxol_channel ); ?>><?php echo esc_html( $pxol_label ); ?></option>
		<?php endforeach; ?>
	</select>
	<input type="search" name="s" value="<?php echo esc_attr( $pxol_filter['search'] ); ?>" placeholder="<?php esc_attr_e( 'Search messages, IP addresses, URLs', 'pixelated-origin-lock' ); ?>">
	<?php submit_button( __( 'Filter', 'pixelated-origin-lock' ), 'secondary', '', false ); ?>
</form>
<?php
if ( $pxol_result['total'] ) {
	CsvExport::form(
		'logs',
		'',
		array(
			'level'   => $pxol_filter['level'],
			'channel' => $pxol_filter['channel'],
			's'       => $pxol_filter['search'],
		)
	);
}
?>

<table class="widefat striped pxol-log">
	<thead><tr>
		<th>#</th>
		<th><?php esc_html_e( 'Time', 'pixelated-origin-lock' ); ?></th>
		<th><?php esc_html_e( 'Level', 'pixelated-origin-lock' ); ?></th>
		<th><?php esc_html_e( 'Area', 'pixelated-origin-lock' ); ?></th>
		<th><?php esc_html_e( 'Message', 'pixelated-origin-lock' ); ?></th>
		<th><?php esc_html_e( 'Request', 'pixelated-origin-lock' ); ?></th>
	</tr></thead>
	<tbody>
	<?php if ( ! $pxol_result['items'] ) : ?>
		<tr><td colspan="6"><?php esc_html_e( 'No log entries match.', 'pixelated-origin-lock' ); ?></td></tr>
	<?php endif; ?>
	<?php
	$pxol_channels = Logger::channels();
	foreach ( $pxol_result['items'] as $pxol_item ) :
		$pxol_user = $pxol_item->user_id ? get_userdata( (int) $pxol_item->user_id ) : null;
		?>
		<tr>
			<td><?php echo (int) $pxol_item->id; ?></td>
			<td class="pxol-nowrap"><?php echo esc_html( wp_date( get_option( 'date_format' ) . ' H:i:s', strtotime( $pxol_item->created_at . ' UTC' ) ) ); ?></td>
			<td><span class="pxol-level pxol-level-<?php echo esc_attr( $pxol_item->level ); ?>"><?php echo esc_html( $pxol_item->level ); ?></span></td>
			<td><?php echo esc_html( $pxol_channels[ $pxol_item->channel ] ?? $pxol_item->channel ); ?></td>
			<td>
				<?php echo esc_html( Logger::shown_message( $pxol_item ) ); ?>
				<?php if ( '' !== (string) $pxol_item->context ) : ?>
					<details><summary><?php esc_html_e( 'Details', 'pixelated-origin-lock' ); ?></summary><pre class="pxol-pre"><?php echo esc_html( (string) wp_json_encode( json_decode( (string) $pxol_item->context ), JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES ) ); ?></pre></details>
				<?php endif; ?>
			</td>
			<td class="pxol-small">
				<?php echo esc_html( (string) $pxol_item->ip ); ?><br>
				<?php echo esc_html( (string) $pxol_item->request_uri ); ?>
				<?php echo $pxol_user ? '<br>' . esc_html( $pxol_user->user_login ) : ''; ?>
			</td>
		</tr>
	<?php endforeach; ?>
	</tbody>
</table>

<?php
if ( $pxol_pages > 1 ) {
	echo '<div class="tablenav"><div class="tablenav-pages">';
	echo wp_kses_post(
		(string) paginate_links(
			array(
				'base'    => add_query_arg( 'paged', '%#%' ),
				'format'  => '',
				'current' => $pxol_filter['page'],
				'total'   => $pxol_pages,
			)
		)
	);
	echo '</div></div>';
}
?>

<p>
	<?php View::button( 'pxol_purge_logs', __( 'Delete old entries now', 'pixelated-origin-lock' ) ); ?>
	<?php View::button( 'pxol_clear_logs', __( 'Delete all entries', 'pixelated-origin-lock' ), 'link-delete', array(), true ); ?>
</p>
