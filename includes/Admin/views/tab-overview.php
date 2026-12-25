<?php
/**
 * Overview tab: whether the site is protected, what needs a look, and the week's numbers. Never asks Cloudflare.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock\Admin;

use Pixelated\OriginLock\Cloudflare\Activity;
use Pixelated\OriginLock\Health;
use Pixelated\OriginLock\Pause;
use Pixelated\OriginLock\Settings;

defined( 'ABSPATH' ) || exit;

$pxol_settings = Settings::all();
$pxol_health   = Health::check();
$pxol_options  = Guide::options();
$pxol_modes    = array(
	Settings::MODE_OFF     => array( __( 'Off', 'pixelated-origin-lock' ), 'pxol-badge-off' ),
	Settings::MODE_MONITOR => array( __( 'Monitor mode', 'pixelated-origin-lock' ), 'pxol-badge-warn' ),
	Settings::MODE_ENFORCE => array( __( 'Blocking', 'pixelated-origin-lock' ), 'pxol-badge-good' ),
);
$pxol_badge    = Settings::MODE_ENFORCE === $pxol_settings['mode'] && Pause::active() ? array( __( 'Blocking paused', 'pixelated-origin-lock' ), 'pxol-badge-warn' ) : $pxol_modes[ $pxol_settings['mode'] ];
$pxol_look     = Dashboard::checks_to_look_at();

View::top_messages();
?>

<div class="pxol-card pxol-wide pxol-verdict <?php echo $pxol_health['ok'] ? 'is-ok' : 'is-bad'; ?>">
	<div class="pxol-verdict-text">
		<p class="pxol-status"><span class="pxol-badge <?php echo esc_attr( $pxol_badge[1] ); ?>"><?php echo esc_html( $pxol_badge[0] ); ?></span></p>
		<h2><?php echo esc_html( $pxol_health['message'] ); ?></h2>
		<p class="description">
			<?php
			/* translators: 1: method, e.g. "Secret header", 2: blocking location, e.g. ".htaccess" */
			echo esc_html( sprintf( __( 'Method: %1$s. Blocking location: %2$s.', 'pixelated-origin-lock' ), $pxol_options[ 'method_' . $pxol_settings['method'] ]['title'], $pxol_options[ 'layer_' . $pxol_settings['layer'] ]['title'] ) );
			?>
			<a href="<?php echo esc_url( Dashboard::url( Dashboard::CHECKS ) ); ?>"><?php esc_html_e( 'See the setup', 'pixelated-origin-lock' ); ?></a>
		</p>
	</div>
	<div class="pxol-verdict-controls">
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
</div>

<?php if ( $pxol_look ) : ?>
<div class="pxol-card pxol-wide pxol-look">
	<h2><?php esc_html_e( 'Needs a look', 'pixelated-origin-lock' ); ?></h2>
	<ul>
		<?php foreach ( array_slice( $pxol_look, 0, 3 ) as $pxol_check ) : ?>
			<li><strong><?php echo esc_html( $pxol_check['title'] ); ?></strong> <a href="<?php echo esc_url( Dashboard::url( Dashboard::CHECKS ) . '#pxol-security-checks' ); ?>"><?php esc_html_e( 'What to do', 'pixelated-origin-lock' ); ?><span class="screen-reader-text">: <?php echo esc_html( $pxol_check['title'] ); ?></span></a></li>
		<?php endforeach; ?>
	</ul>
	<?php if ( count( $pxol_look ) > 3 ) : ?>
		<?php /* translators: %d: number of checks */ ?>
		<p><a href="<?php echo esc_url( Dashboard::url( Dashboard::CHECKS ) . '#pxol-security-checks' ); ?>"><?php echo esc_html( sprintf( __( '%d more under Checks', 'pixelated-origin-lock' ), count( $pxol_look ) - 3 ) ); ?></a></p>
	<?php endif; ?>
</div>
<?php endif; ?>

<?php
Dashboard::tiles( Activity::available() ? Activity::last() : null );
Dashboard::days_chart( '<a href="' . esc_url( Dashboard::url( Dashboard::TRENDS ) ) . '">' . esc_html__( 'See Trends', 'pixelated-origin-lock' ) . '</a>' );
