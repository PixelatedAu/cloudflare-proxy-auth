<?php
/**
 * Setup wizard view.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock\Admin;

use Pixelated\OriginLock\Cloudflare\Connector;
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
// Back submits the form too, so a choice made on this step is kept (without requiring one).
$pxol_buttons   = static function ( string $label = '' ) use ( $pxol_previous ) {
	echo '<p class="pxol-wizard-nav">';
	if ( '' !== $pxol_previous ) {
		echo '<button type="submit" class="button" name="pxol_direction" value="back" formnovalidate>' . esc_html__( 'Back', 'pixelated-origin-lock' ) . '</button> ';
	}
	submit_button( '' !== $label ? $label : __( 'Continue', 'pixelated-origin-lock' ), 'primary', 'submit', false );
	echo '</p></form>';
};
$pxol_back_link = static function () use ( $pxol_previous ) {
	if ( '' !== $pxol_previous ) {
		echo '<a class="button" href="' . esc_url( Admin::url( Admin::PAGE_WIZARD, array( 'step' => $pxol_previous ) ) ) . '">' . esc_html__( 'Back', 'pixelated-origin-lock' ) . '</a> ';
	}
};
$pxol_heading   = static function ( string $step, string $title ) {
	/* translators: 1: step number, 2: step title */
	echo '<h2>' . esc_html( sprintf( __( 'Step %1$d: %2$s', 'pixelated-origin-lock' ), Wizard::number( $step ), $title ) ) . '</h2>';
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
		$pxol_heading( 'check', __( 'Check your server', 'pixelated-origin-lock' ) );
		echo '<p>' . esc_html__( 'The plugin will check which web server you have, whether this site is behind Cloudflare®, whether your server replaces the Cloudflare® address with the visitor\'s, whether it can edit .htaccess and reach the internet, and what the server\'s own IP addresses are. Nothing is changed.', 'pixelated-origin-lock' ) . '</p>';
		View::button( 'pxol_detect', $pxol_detection ? __( 'Run the checks again', 'pixelated-origin-lock' ) : __( 'Run the checks', 'pixelated-origin-lock' ), $pxol_detection ? 'secondary' : 'primary' );
		if ( $pxol_detection ) {
			View::detection_summary( $pxol_detection );
			View::problems();
			$pxol_nav( 'check', array() );
			$pxol_buttons();
		}
		break;

	case 'method':
		$pxol_heading( 'method', __( 'How should Cloudflare® traffic be recognised?', 'pixelated-origin-lock' ) );
		$pxol_selected = Wizard::selected( 'method', $pxol_recommend['ip_available'] ? array( Settings::METHOD_KEY, Settings::METHOD_IP, Settings::METHOD_BOTH ) : array( Settings::METHOD_KEY ) );
		$pxol_nav( 'method', array( 'method' ) );
		View::method_choices( $pxol_selected, $pxol_recommend );
		$pxol_buttons();
		break;

	case 'layer':
		$pxol_heading( 'layer', __( 'Where should requests be blocked?', 'pixelated-origin-lock' ) );
		$pxol_server   = $pxol_detection['server'] ?? Environment::server();
		$pxol_disabled = '';
		if ( ! $pxol_recommend['htaccess_available'] ) {
			/* translators: %s: web server name */
			$pxol_disabled = sprintf( __( 'Not available: %s does not read .htaccess files.', 'pixelated-origin-lock' ), Environment::label( $pxol_server ) );
		} elseif ( Settings::uses_ip( (string) $pxol_settings['method'] ) && ! Environment::supports_htaccess_require( $pxol_server ) ) {
			/* translators: %s: web server name */
			$pxol_disabled = sprintf( __( 'Not available with the IP address method: %s cannot use "Require ip" rules in .htaccess.', 'pixelated-origin-lock' ), Environment::label( $pxol_server ) );
		} elseif ( Settings::METHOD_IP === (string) $pxol_settings['method'] && \Pixelated\OriginLock\Cloudflare\Detector::ip_check_in_wordpress_only() ) {
			$pxol_disabled = __( 'Not available with the IP address method on its own: your server replaces the Cloudflare® address before .htaccess runs. Choose both checks to use .htaccess.', 'pixelated-origin-lock' );
		}
		$pxol_selected = Wizard::selected( 'layer', '' === $pxol_disabled ? array( Settings::LAYER_HTACCESS, Settings::LAYER_PHP ) : array( Settings::LAYER_PHP ) );
		$pxol_nav( 'layer', array( 'layer' ) );
		View::choice( 'layer', Settings::LAYER_HTACCESS, $pxol_selected, 'layer_htaccess', Settings::LAYER_HTACCESS === $pxol_recommend['layer'] && '' === $pxol_disabled, $pxol_disabled, true );
		View::choice( 'layer', Settings::LAYER_PHP, $pxol_selected, 'layer_php', Settings::LAYER_PHP === $pxol_recommend['layer'] || '' !== $pxol_disabled, '', true );
		echo '<p class="pxol-reason">' . esc_html( $pxol_recommend['reasons']['layer'] ) . '</p>';
		$pxol_buttons();
		break;

	case 'server':
		$pxol_heading( 'server', __( 'Confirm your server\'s own addresses', 'pixelated-origin-lock' ) );
		$pxol_nav( 'server', array( 'server_ips' ) );
		View::server_ips_field();
		$pxol_buttons();
		break;

	case 'key':
		$pxol_heading( 'key', __( 'How should the key be managed?', 'pixelated-origin-lock' ) );
		$pxol_nav( 'key', array( 'key_source', 'header_name' ) );
		View::key_source_choices( Wizard::selected( 'key_source', array( Settings::KEY_SOURCE_API, Settings::KEY_SOURCE_MANUAL ) ), true );
		View::header_name_field( (string) $pxol_settings['header_name'] );
		$pxol_buttons();
		break;

	case 'connect':
		if ( ! Settings::uses_key( (string) $pxol_settings['method'] ) ) {
			$pxol_heading( 'connect', __( 'The Cloudflare® IP addresses', 'pixelated-origin-lock' ) );
			View::ip_section();
		} elseif ( Settings::KEY_SOURCE_API === $pxol_settings['key_source'] ) {
			$pxol_heading( 'connect', __( 'Connect Cloudflare®', 'pixelated-origin-lock' ) );
			echo '<p>' . esc_html__( 'Create an API token in Cloudflare® and paste it here. The plugin checks it and sets up Cloudflare® for you, without leaving this page.', 'pixelated-origin-lock' ) . '</p>';
			View::connect_form( true );
		} else {
			$pxol_heading( 'connect', __( 'Add your key in Cloudflare®', 'pixelated-origin-lock' ) );
			View::key_setup();
		}
		$pxol_ready = ! Settings::uses_key( (string) $pxol_settings['method'] ) || ( Settings::KEY_SOURCE_API === $pxol_settings['key_source'] ? Connector::connected() : KeyManager::has_key() );
		$pxol_nav( 'connect', array() );
		echo '<p class="pxol-wizard-nav">';
		echo '<button type="submit" class="button" name="pxol_direction" value="back" formnovalidate>' . esc_html__( 'Back', 'pixelated-origin-lock' ) . '</button> ';
		echo '<button type="submit" class="button button-primary" data-pxol-continue ' . disabled( $pxol_ready, false, false ) . '>' . esc_html__( 'Continue', 'pixelated-origin-lock' ) . '</button>';
		if ( ! $pxol_ready ) {
			echo ' <span class="description" data-pxol-continue-hint>' . esc_html( Settings::KEY_SOURCE_API === $pxol_settings['key_source'] ? __( 'Continue is available once the token is verified.', 'pixelated-origin-lock' ) : __( 'Continue is available once a key exists.', 'pixelated-origin-lock' ) ) . '</span>';
		}
		echo '</p></form>';
		break;

	case 'access':
		$pxol_heading( 'access', __( 'Who can manage this plugin?', 'pixelated-origin-lock' ) );
		$pxol_nav( 'access', array( 'access_roles', 'access_users' ) );
		View::access_fields();
		$pxol_buttons();
		break;

	case 'activate':
		$pxol_heading( 'activate', __( 'Turn it on', 'pixelated-origin-lock' ) );
		$pxol_browser = Probe::observe( $_SERVER ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Read-only observation.
		if ( Settings::uses_key( (string) $pxol_settings['method'] ) ) {
			if ( '' !== $pxol_browser['key_slot'] ) {
				echo '<p class="pxol-badge pxol-badge-good">' . esc_html__( 'Your own request to this page carried the correct key. Cloudflare® is set up correctly.', 'pixelated-origin-lock' ) . '</p>';
			} elseif ( $pxol_browser['via_cloudflare'] ) {
				echo '<p class="pxol-badge pxol-badge-warn">' . esc_html__( 'Your request came through Cloudflare® but without the correct key yet. If you just deployed the rule, wait a minute and reload this page.', 'pixelated-origin-lock' ) . '</p>';
			}
		}
		echo '<p>' . esc_html__( 'Before anything is blocked, the plugin tests a real request through Cloudflare®. If the test fails, nothing changes and you will see why.', 'pixelated-origin-lock' ) . '</p>';
		View::form_open( 'pxol_apply' );
		echo '<input type="hidden" name="pxol_from_wizard" value="1">';
		foreach ( array(
			Settings::MODE_MONITOR => 'mode_monitor',
			Settings::MODE_ENFORCE => 'mode_enforce',
		) as $pxol_mode => $pxol_guide_key ) {
			$pxol_guide = Guide::options()[ $pxol_guide_key ];
			echo '<div class="pxol-choice"><label><input type="radio" name="pxol_mode" value="' . esc_attr( $pxol_mode ) . '" required> <strong>' . esc_html( $pxol_guide['title'] ) . '</strong></label>';
			if ( Settings::MODE_MONITOR === $pxol_mode ) {
				echo ' <span class="pxol-badge pxol-badge-good">' . esc_html__( 'Recommended first', 'pixelated-origin-lock' ) . '</span>';
			}
			View::explain( $pxol_guide );
			echo '</div>';
		}
		echo '<p class="pxol-wizard-nav">';
		$pxol_back_link();
		submit_button( __( 'Test and turn on', 'pixelated-origin-lock' ), 'primary', 'submit', false );
		echo '</p></form>';
		break;

	case 'done':
		echo '<h2>' . esc_html__( 'All set', 'pixelated-origin-lock' ) . '</h2>';
		if ( Settings::MODE_MONITOR === $pxol_settings['mode'] ) {
			echo '<p>' . esc_html__( 'Monitor mode is on. Leave it for a day or two, then check the log for "Would have blocked" entries. If they are all unwanted traffic, turn on blocking from the dashboard.', 'pixelated-origin-lock' ) . '</p>';
		} else {
			echo '<p>' . esc_html__( 'Protection is on. Requests that do not come through Cloudflare® are blocked.', 'pixelated-origin-lock' ) . '</p>';
		}
		echo '<p><a class="button button-primary" href="' . esc_url( Admin::url( Admin::PAGE_DASHBOARD ) ) . '">' . esc_html__( 'Go to the dashboard', 'pixelated-origin-lock' ) . '</a></p>';
		break;
}
?>
</div>
