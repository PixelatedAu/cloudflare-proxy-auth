<?php
/**
 * Setup wizard view.
 *
 * @package Pixelated\OriginLock
 */

namespace Pixelated\OriginLock\Admin;

use Pixelated\OriginLock\Cloudflare\Detector;
use Pixelated\OriginLock\KeyManager;
use Pixelated\OriginLock\Probe;
use Pixelated\OriginLock\Server\Environment;
use Pixelated\OriginLock\Settings;

defined( 'ABSPATH' ) || exit;

$pxol_step      = Wizard::current();
$pxol_steps     = Wizard::steps();
$pxol_settings  = Settings::all();
$pxol_detection = Detector::last();
$pxol_recommend = Guide::recommend();
$pxol_previous  = Wizard::previous_step( $pxol_step );
$pxol_nav       = static function ( string $step, array $fields ) {
	View::form_open( 'pxol_wizard', $fields, 'pxol-wizard-form' );
	echo '<input type="hidden" name="pxol_step" value="' . esc_attr( $step ) . '">';
};
$pxol_buttons   = static function ( string $label = '' ) use ( $pxol_previous ) {
	echo '<p class="pxol-wizard-nav">';
	if ( '' !== $pxol_previous ) {
		echo '<a class="button" href="' . esc_url( Admin::url( Admin::PAGE_WIZARD, array( 'step' => $pxol_previous ) ) ) . '">' . esc_html__( 'Back', 'pixelated-origin-lock' ) . '</a> ';
	}
	submit_button( '' !== $label ? $label : __( 'Continue', 'pixelated-origin-lock' ), 'primary', 'submit', false );
	echo '</p></form>';
};
?>
<h1><?php esc_html_e( 'Origin Lock setup', 'pixelated-origin-lock' ); ?></h1>

<ol class="pxol-progress">
	<?php foreach ( $pxol_steps as $pxol_key => $pxol_label ) : ?>
		<li class="<?php echo esc_attr( $pxol_key === $pxol_step ? 'is-current' : '' ); ?>"><?php echo esc_html( $pxol_label ); ?></li>
	<?php endforeach; ?>
</ol>

<div class="pxol-card pxol-wizard">
<?php
switch ( $pxol_step ) {
	case 'check':
		echo '<h2>' . esc_html__( 'Step 1: Check your server', 'pixelated-origin-lock' ) . '</h2>';
		echo '<p>' . esc_html__( 'The plugin will check which web server you have, whether this site is behind Cloudflare, whether your server rewrites visitor IP addresses, whether it can edit .htaccess and reach the internet, and what the server\'s own IP addresses are. Nothing is changed.', 'pixelated-origin-lock' ) . '</p>';
		View::button( 'pxol_detect', $pxol_detection ? __( 'Run the checks again', 'pixelated-origin-lock' ) : __( 'Run the checks', 'pixelated-origin-lock' ), $pxol_detection ? 'secondary' : 'primary' );
		if ( $pxol_detection ) {
			View::detection_summary( $pxol_detection );
			View::problems();
			$pxol_nav( 'check', array() );
			$pxol_buttons();
		}
		break;

	case 'method':
		echo '<h2>' . esc_html__( 'Step 2: How should Cloudflare traffic be recognised?', 'pixelated-origin-lock' ) . '</h2>';
		$pxol_nav( 'method', array( 'method' ) );
		View::choice( 'method', Settings::METHOD_KEY, $pxol_settings['method'], 'method_key', true );
		View::choice(
			'method',
			Settings::METHOD_IP,
			$pxol_settings['method'],
			'method_ip',
			false,
			$pxol_recommend['ip_available'] ? '' : __( 'Not available: your server replaces Cloudflare\'s address with the visitor\'s, so every visitor would look like they came from outside Cloudflare and be blocked.', 'pixelated-origin-lock' )
		);
		echo '<p class="pxol-reason">' . esc_html( $pxol_recommend['reasons']['method'] ) . '</p>';
		$pxol_buttons();
		break;

	case 'layer':
		echo '<h2>' . esc_html__( 'Step 3: Where should requests be blocked?', 'pixelated-origin-lock' ) . '</h2>';
		$pxol_server   = $pxol_detection['server'] ?? Environment::server();
		$pxol_disabled = '';
		if ( ! $pxol_recommend['htaccess_available'] ) {
			/* translators: %s: web server name */
			$pxol_disabled = sprintf( __( 'Not available: %s does not read .htaccess files.', 'pixelated-origin-lock' ), Environment::label( $pxol_server ) );
		} elseif ( Settings::METHOD_IP === $pxol_settings['method'] && ! Environment::supports_htaccess_require( $pxol_server ) ) {
			/* translators: %s: web server name */
			$pxol_disabled = sprintf( __( 'Not available with the IP method: %s cannot use "Require ip" rules in .htaccess.', 'pixelated-origin-lock' ), Environment::label( $pxol_server ) );
		}
		$pxol_nav( 'layer', array( 'layer' ) );
		View::choice( 'layer', Settings::LAYER_HTACCESS, $pxol_settings['layer'], 'layer_htaccess', Settings::LAYER_HTACCESS === $pxol_recommend['layer'] && '' === $pxol_disabled, $pxol_disabled );
		View::choice( 'layer', Settings::LAYER_PHP, $pxol_settings['layer'], 'layer_php', Settings::LAYER_PHP === $pxol_recommend['layer'] || '' !== $pxol_disabled );
		echo '<p class="pxol-reason">' . esc_html( $pxol_recommend['reasons']['layer'] ) . '</p>';
		$pxol_buttons();
		break;

	case 'server':
		echo '<h2>' . esc_html__( 'Step 4: Confirm your server\'s own addresses', 'pixelated-origin-lock' ) . '</h2>';
		$pxol_nav( 'server', array( 'server_ips' ) );
		View::server_ips_field();
		$pxol_buttons();
		break;

	case 'connect':
		if ( Settings::METHOD_IP === $pxol_settings['method'] ) {
			echo '<h2>' . esc_html__( 'Step 5: Cloudflare\'s IP addresses', 'pixelated-origin-lock' ) . '</h2>';
			View::ip_section();
		} else {
			echo '<h2>' . esc_html__( 'Step 5: Connect Cloudflare', 'pixelated-origin-lock' ) . '</h2>';
			View::key_section();
		}
		$pxol_ready = Settings::METHOD_IP === $pxol_settings['method'] || KeyManager::has_key();
		if ( $pxol_ready ) {
			$pxol_nav( 'connect', array() );
			$pxol_buttons();
		}
		break;

	case 'activate':
		echo '<h2>' . esc_html__( 'Step 6: Turn it on', 'pixelated-origin-lock' ) . '</h2>';
		$pxol_browser = Probe::observe( $_SERVER ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Read-only observation.
		if ( Settings::METHOD_KEY === $pxol_settings['method'] ) {
			if ( '' !== $pxol_browser['key_slot'] ) {
				echo '<p class="pxol-badge pxol-badge-good">' . esc_html__( 'Your own request to this page carried the correct key. Cloudflare is set up correctly.', 'pixelated-origin-lock' ) . '</p>';
			} elseif ( $pxol_browser['via_cloudflare'] ) {
				echo '<p class="pxol-badge pxol-badge-warn">' . esc_html__( 'Your request came through Cloudflare but without the correct key yet. If you just deployed the rule, wait a minute and reload this page.', 'pixelated-origin-lock' ) . '</p>';
			}
		}
		echo '<p>' . esc_html__( 'Before anything is blocked, the plugin tests a real request through Cloudflare. If the test fails, nothing changes and you will see why.', 'pixelated-origin-lock' ) . '</p>';
		View::form_open( 'pxol_apply' );
		echo '<input type="hidden" name="pxol_from_wizard" value="1">';
		foreach ( array(
			Settings::MODE_MONITOR => 'mode_monitor',
			Settings::MODE_ENFORCE => 'mode_enforce',
		) as $pxol_mode => $pxol_guide_key ) {
			$pxol_guide = Guide::options()[ $pxol_guide_key ];
			echo '<div class="pxol-choice"><label><input type="radio" name="pxol_mode" value="' . esc_attr( $pxol_mode ) . '" ' . checked( Settings::MODE_MONITOR === $pxol_mode, true, false ) . '> <strong>' . esc_html( $pxol_guide['title'] ) . '</strong></label>';
			if ( Settings::MODE_MONITOR === $pxol_mode ) {
				echo ' <span class="pxol-badge pxol-badge-good">' . esc_html__( 'Recommended first', 'pixelated-origin-lock' ) . '</span>';
			}
			View::explain( $pxol_guide );
			echo '</div>';
		}
		echo '<p class="pxol-wizard-nav"><a class="button" href="' . esc_url( Admin::url( Admin::PAGE_WIZARD, array( 'step' => 'connect' ) ) ) . '">' . esc_html__( 'Back', 'pixelated-origin-lock' ) . '</a> ';
		submit_button( __( 'Test and turn on', 'pixelated-origin-lock' ), 'primary', 'submit', false );
		echo '</p></form>';
		break;

	case 'done':
		echo '<h2>' . esc_html__( 'All set', 'pixelated-origin-lock' ) . '</h2>';
		if ( Settings::MODE_MONITOR === $pxol_settings['mode'] ) {
			echo '<p>' . esc_html__( 'Monitor mode is on. Leave it for a day or two, then check the log for "Would have blocked" entries. If they are all unwanted traffic, turn on blocking from the dashboard.', 'pixelated-origin-lock' ) . '</p>';
		} else {
			echo '<p>' . esc_html__( 'Protection is on. Requests that do not come through Cloudflare are blocked.', 'pixelated-origin-lock' ) . '</p>';
		}
		echo '<p><a class="button button-primary" href="' . esc_url( Admin::url( Admin::PAGE_DASHBOARD ) ) . '">' . esc_html__( 'Go to the dashboard', 'pixelated-origin-lock' ) . '</a></p>';
		break;
}
?>
</div>
