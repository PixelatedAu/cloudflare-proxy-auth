<?php
/**
 * Dashboard view.
 *
 * @package Pixelated\OriginLock
 */

namespace Pixelated\OriginLock\Admin;

use Pixelated\OriginLock\Cloudflare\Detector;
use Pixelated\OriginLock\Cloudflare\OriginCertificate;
use Pixelated\OriginLock\Guard;
use Pixelated\OriginLock\Htaccess;
use Pixelated\OriginLock\KeyManager;
use Pixelated\OriginLock\Logger;
use Pixelated\OriginLock\Pause;
use Pixelated\OriginLock\Probe;
use Pixelated\OriginLock\Server\ServerIpDetector;
use Pixelated\OriginLock\Settings;

defined( 'ABSPATH' ) || exit;

$pxol_settings  = Settings::all();
$pxol_detection = Detector::last();
$pxol_browser   = Probe::observe( $_SERVER ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Read-only observation.
$pxol_options   = Guide::options();
$pxol_modes     = array(
	Settings::MODE_OFF     => array( __( 'Off', 'pixelated-origin-lock' ), 'pxol-badge-off' ),
	Settings::MODE_MONITOR => array( __( 'Monitor only', 'pixelated-origin-lock' ), 'pxol-badge-warn' ),
	Settings::MODE_ENFORCE => array( __( 'Blocking', 'pixelated-origin-lock' ), 'pxol-badge-good' ),
);
?>
<h1><?php esc_html_e( 'Origin Lock for Cloudflare', 'pixelated-origin-lock' ); ?></h1>

<?php if ( ! $pxol_settings['wizard_completed'] && Settings::MODE_OFF === $pxol_settings['mode'] ) : ?>
	<div class="notice notice-info pxol-cta">
		<p><strong><?php esc_html_e( 'Not set up yet.', 'pixelated-origin-lock' ); ?></strong> <?php esc_html_e( 'The setup wizard checks your server, recommends the best options and turns protection on safely, step by step.', 'pixelated-origin-lock' ); ?></p>
		<p><a class="button button-primary" href="<?php echo esc_url( Admin::url( Admin::PAGE_WIZARD ) ); ?>"><?php esc_html_e( 'Start the setup wizard', 'pixelated-origin-lock' ); ?></a></p>
	</div>
<?php endif; ?>

<?php if ( Guard::bypassed() ) : ?>
	<div class="notice notice-warning"><p><strong><?php esc_html_e( 'Emergency switch is on.', 'pixelated-origin-lock' ); ?></strong> <?php esc_html_e( 'PXOL_EMERGENCY_DISABLE is set in wp-config.php, so nothing is blocked and the .htaccess rules have been removed. Remove that line to turn protection back on.', 'pixelated-origin-lock' ); ?></p></div>
<?php endif; ?>

<?php View::problems(); ?>

<?php View::certificate_notice(); ?>

<div class="pxol-grid">
	<div class="pxol-card">
		<h2><?php esc_html_e( 'Status', 'pixelated-origin-lock' ); ?></h2>
		<?php if ( Settings::MODE_ENFORCE === $pxol_settings['mode'] && Pause::active() ) : ?>
			<p class="pxol-status"><span class="pxol-badge pxol-badge-warn"><?php esc_html_e( 'Blocking paused', 'pixelated-origin-lock' ); ?></span></p>
		<?php else : ?>
			<p class="pxol-status"><span class="pxol-badge <?php echo esc_attr( $pxol_modes[ $pxol_settings['mode'] ][1] ); ?>"><?php echo esc_html( $pxol_modes[ $pxol_settings['mode'] ][0] ); ?></span></p>
		<?php endif; ?>
		<table class="widefat striped pxol-table"><tbody>
			<tr><th><?php esc_html_e( 'Method', 'pixelated-origin-lock' ); ?></th><td><?php echo esc_html( $pxol_options[ 'method_' . $pxol_settings['method'] ]['title'] ); ?></td></tr>
			<tr><th><?php esc_html_e( 'Blocking in', 'pixelated-origin-lock' ); ?></th><td><?php echo esc_html( $pxol_options[ 'layer_' . $pxol_settings['layer'] ]['title'] ); ?></td></tr>
			<?php if ( Settings::METHOD_KEY === $pxol_settings['method'] ) : ?>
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

		<?php if ( Settings::MODE_ENFORCE === $pxol_settings['mode'] ) : ?>
			<h3><?php esc_html_e( 'Pause blocking', 'pixelated-origin-lock' ); ?></h3>
			<?php if ( Pause::active() ) : ?>
				<p><span class="pxol-badge pxol-badge-warn"><?php esc_html_e( 'Paused', 'pixelated-origin-lock' ); ?></span> <?php echo esc_html( ucfirst( Pause::until_label() ) ); ?>.</p>
				<p><?php View::button( 'pxol_resume', __( 'Resume blocking now', 'pixelated-origin-lock' ), 'primary' ); ?></p>
			<?php else : ?>
				<p class="description"><?php esc_html_e( 'Troubleshooting? Pause the blocking for a while instead of deactivating the plugin. It turns back on by itself, and what would have been blocked is logged.', 'pixelated-origin-lock' ); ?></p>
				<?php View::form_open( 'pxol_pause', array(), 'pxol-inline' ); ?>
					<select name="pxol_minutes" aria-label="<?php esc_attr_e( 'How long to pause', 'pixelated-origin-lock' ); ?>">
						<?php foreach ( Pause::DURATIONS as $pxol_minutes ) : ?>
							<option value="<?php echo esc_attr( (string) $pxol_minutes ); ?>" <?php selected( 30, $pxol_minutes ); ?>><?php echo esc_html( Pause::label( $pxol_minutes ) ); ?></option>
						<?php endforeach; ?>
					</select>
					<?php submit_button( __( 'Pause', 'pixelated-origin-lock' ), 'secondary', 'submit', false ); ?>
				</form>
			<?php endif; ?>
		<?php endif; ?>

		<h3><?php esc_html_e( 'Change mode', 'pixelated-origin-lock' ); ?></h3>
		<?php View::form_open( 'pxol_apply' ); ?>
			<p>
				<?php foreach ( $pxol_modes as $pxol_mode => $pxol_mode_info ) : ?>
					<label class="pxol-mode"><input type="radio" name="pxol_mode" value="<?php echo esc_attr( $pxol_mode ); ?>" <?php checked( $pxol_settings['mode'], $pxol_mode ); ?>> <?php echo esc_html( $pxol_mode_info[0] ); ?></label>
				<?php endforeach; ?>
			</p>
			<?php submit_button( __( 'Apply', 'pixelated-origin-lock' ), 'primary', 'submit', false ); ?>
		</form>
	</div>

	<div class="pxol-card">
		<h2><?php esc_html_e( 'Your request right now', 'pixelated-origin-lock' ); ?></h2>
		<p class="description"><?php esc_html_e( 'This is how your own visit to this page reached the server.', 'pixelated-origin-lock' ); ?></p>
		<table class="widefat striped pxol-table"><tbody>
			<tr><th><?php esc_html_e( 'Came through Cloudflare', 'pixelated-origin-lock' ); ?></th><td><?php echo esc_html( View::yes_no( $pxol_browser['via_cloudflare'] ) ); ?></td></tr>
			<tr><th><?php esc_html_e( 'Connecting address', 'pixelated-origin-lock' ); ?></th><td><code><?php echo esc_html( $pxol_browser['remote_addr'] ); ?></code> <?php echo $pxol_browser['remote_is_cf'] ? esc_html__( '(Cloudflare)', 'pixelated-origin-lock' ) : ''; ?></td></tr>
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

		<h2><?php esc_html_e( 'Checks', 'pixelated-origin-lock' ); ?></h2>
		<?php View::detection_summary( $pxol_detection ); ?>
		<p><?php View::button( 'pxol_detect', __( 'Check now', 'pixelated-origin-lock' ) ); ?></p>
	</div>
</div>

<?php if ( Settings::MODE_ENFORCE === $pxol_settings['mode'] ) : ?>
	<div class="pxol-card">
		<h2><?php esc_html_e( 'Confirm it from outside', 'pixelated-origin-lock' ); ?></h2>
		<?php
		$pxol_host   = (string) wp_parse_url( home_url(), PHP_URL_HOST );
		$pxol_origin = ServerIpDetector::public_address( (array) ( $pxol_detection['server_ips'] ?? array() ), OriginCertificate::last() );
		if ( $pxol_origin ) {
			$pxol_why = array(
				'certificate' => __( 'it answers for your site on port 443', 'pixelated-origin-lock' ),
				'server'      => __( 'your web server receives requests on it', 'pixelated-origin-lock' ),
				'dns'         => __( 'your domain\'s DNS points straight at it', 'pixelated-origin-lock' ),
				'outgoing'    => __( 'your server\'s public outgoing address, which on most hosting is also the incoming one', 'pixelated-origin-lock' ),
			);
			echo '<p>' . esc_html(
				sprintf(
					/* translators: 1: IP address, 2: reason */
					__( 'To prove direct access is blocked, run this from any computer (not the server). It should print "403". It connects straight to %1$s, the address the plugin found for your server (%2$s). If your host lists a different public IP address for your site, use that instead.', 'pixelated-origin-lock' ),
					$pxol_origin['ip'],
					$pxol_why[ $pxol_origin['kind'] ] ?? __( 'detected during the checks', 'pixelated-origin-lock' )
				)
			) . '</p>';
		} else {
			echo '<p>' . esc_html__( 'To prove direct access is blocked, run this from any computer (not the server), replacing ORIGIN_IP with your server\'s public IP address (your host can tell you what it is). It should print "403".', 'pixelated-origin-lock' ) . '</p>';
		}
		$pxol_target = $pxol_origin ? ( str_contains( $pxol_origin['ip'], ':' ) ? '[' . $pxol_origin['ip'] . ']' : $pxol_origin['ip'] ) : 'ORIGIN_IP';
		View::code_block( sprintf( 'curl -s -o /dev/null -w "%%{http_code}\n" --resolve %1$s:443:%2$s https://%1$s/', $pxol_host, $pxol_target ) );
		?>
	</div>
<?php endif; ?>

<div class="pxol-card">
	<h2><?php esc_html_e( 'Recent activity', 'pixelated-origin-lock' ); ?></h2>
	<?php
	$pxol_recent = Logger::query( array( 'per_page' => 8 ) );
	if ( ! $pxol_recent['items'] ) {
		echo '<p>' . esc_html__( 'Nothing logged yet.', 'pixelated-origin-lock' ) . '</p>';
	} else {
		echo '<table class="widefat striped pxol-table"><tbody>';
		foreach ( $pxol_recent['items'] as $pxol_item ) {
			printf(
				'<tr><td class="pxol-nowrap">%s</td><td><span class="pxol-level pxol-level-%s">%s</span></td><td>%s</td></tr>',
				esc_html( wp_date( 'M j, H:i', strtotime( $pxol_item->created_at . ' UTC' ) ) ),
				esc_attr( $pxol_item->level ),
				esc_html( $pxol_item->level ),
				esc_html( $pxol_item->message )
			);
		}
		echo '</tbody></table>';
	}
	?>
	<p><a href="<?php echo esc_url( Admin::url( Admin::PAGE_LOGS ) ); ?>"><?php esc_html_e( 'View all logs', 'pixelated-origin-lock' ); ?></a></p>
</div>

<div class="pxol-card">
	<h2><?php esc_html_e( 'If you ever get locked out', 'pixelated-origin-lock' ); ?></h2>
	<ol>
		<li><?php esc_html_e( 'Add this line to wp-config.php (above "That\'s all, stop editing"):', 'pixelated-origin-lock' ); ?> <code>define( 'PXOL_EMERGENCY_DISABLE', true );</code></li>
		<li><?php esc_html_e( 'If .htaccess blocking was on, also delete the block between "# BEGIN force all traffic through Cloudflare" and "# END force all traffic through Cloudflare" in .htaccess, using FTP or your host\'s file manager.', 'pixelated-origin-lock' ); ?></li>
		<li><?php esc_html_e( 'With WP-CLI you can run:', 'pixelated-origin-lock' ); ?> <code>wp origin-lock off</code></li>
	</ol>
</div>
