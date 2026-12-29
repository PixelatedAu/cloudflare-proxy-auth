<?php
/**
 * Settings view.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock\Admin;

use Pixelated\OriginLock\Access;
use Pixelated\OriginLock\Cloudflare\IpRanges;
use Pixelated\OriginLock\Htaccess;
use Pixelated\OriginLock\KeyManager;
use Pixelated\OriginLock\Logger;
use Pixelated\OriginLock\Rules;
use Pixelated\OriginLock\Configurator;
use Pixelated\OriginLock\Server\Environment;
use Pixelated\OriginLock\Settings;

defined( 'ABSPATH' ) || exit;

$pxol_settings  = Settings::all();
$pxol_recommend = Guide::recommend();
$pxol_server    = Environment::server();
?>
<h1><?php esc_html_e( 'Origin Lock settings', 'pixelated-origin-lock' ); ?></h1>
<p><?php esc_html_e( 'Changes to the method, blocking location or server addresses are tested and re-applied straight away while protection is on. If a change would block visitors, it is undone and you will see why.', 'pixelated-origin-lock' ); ?></p>
<?php if ( Admin::configured() ) : ?>
	<p class="pxol-wizard-again"><a class="button" href="<?php echo esc_url( Admin::url( Admin::PAGE_WIZARD ) ); ?>"><?php esc_html_e( 'Run the Setup Wizard Again', 'pixelated-origin-lock' ); ?></a></p>
<?php endif; ?>

<?php
$pxol_tabs = array(
	'method'       => __( 'Method', 'pixelated-origin-lock' ),
	'key'          => Settings::uses_key( (string) $pxol_settings['method'] ) ? __( 'Key and Cloudflare®', 'pixelated-origin-lock' ) : __( 'Cloudflare® IP addresses', 'pixelated-origin-lock' ),
	'server'       => __( 'Server addresses', 'pixelated-origin-lock' ),
	'plugins'      => __( 'Other plugins', 'pixelated-origin-lock' ),
	'access'       => __( 'Access', 'pixelated-origin-lock' ),
	'alerts'       => __( 'Email alerts', 'pixelated-origin-lock' ),
	'logging'      => __( 'Logging', 'pixelated-origin-lock' ),
	'deactivation' => __( 'Deactivation', 'pixelated-origin-lock' ),
	'htaccess'     => __( '.htaccess', 'pixelated-origin-lock' ),
	'transfer'     => __( 'Import/Export', 'pixelated-origin-lock' ),
);
$pxol_tab  = isset( $_GET['tab'] ) ? sanitize_key( wp_unslash( $_GET['tab'] ) ) : 'method'; // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Navigation only.
$pxol_tab  = array_key_exists( $pxol_tab, $pxol_tabs ) ? $pxol_tab : 'method';
?>
<nav class="nav-tab-wrapper pxol-tabs" aria-label="<?php esc_attr_e( 'Settings sections', 'pixelated-origin-lock' ); ?>">
	<?php foreach ( $pxol_tabs as $pxol_key => $pxol_label ) : ?>
		<a href="<?php echo esc_url( Admin::url( Admin::PAGE_SETTINGS, array( 'tab' => $pxol_key ) ) ); ?>" class="nav-tab <?php echo esc_attr( $pxol_key === $pxol_tab ? 'nav-tab-active' : '' ); ?>" <?php echo $pxol_key === $pxol_tab ? 'aria-current="page"' : ''; ?>><?php echo esc_html( $pxol_label ); ?></a>
	<?php endforeach; ?>
</nav>

<?php if ( 'method' === $pxol_tab ) : ?>
<div class="pxol-card">
	<h2><?php esc_html_e( 'Method and blocking location', 'pixelated-origin-lock' ); ?></h2>
	<?php View::form_open( 'pxol_save_settings', array( 'method', 'layer' ) ); ?>
		<h3><?php esc_html_e( 'Method', 'pixelated-origin-lock' ); ?></h3>
		<?php View::method_choices( (string) $pxol_settings['method'], $pxol_recommend ); ?>
		<h3><?php esc_html_e( 'Blocking location', 'pixelated-origin-lock' ); ?></h3>
		<?php
		View::choice( 'layer', Settings::LAYER_HTACCESS, $pxol_settings['layer'], 'layer_htaccess', Settings::LAYER_HTACCESS === $pxol_recommend['layer'], $pxol_recommend['htaccess_available'] ? '' : __( 'Not available on this web server.', 'pixelated-origin-lock' ) );
		View::choice( 'layer', Settings::LAYER_PHP, $pxol_settings['layer'], 'layer_php', Settings::LAYER_PHP === $pxol_recommend['layer'] );
		?>
		<p class="pxol-reason"><?php echo esc_html( $pxol_recommend['reasons']['layer'] ); ?></p>
		<?php submit_button( __( 'Save', 'pixelated-origin-lock' ) ); ?>
	</form>
</div>
<?php endif; ?>

<?php if ( 'key' === $pxol_tab ) : ?>
<div class="pxol-card">
	<h2><?php echo esc_html( Settings::uses_key( (string) $pxol_settings['method'] ) ? __( 'Key and Cloudflare®', 'pixelated-origin-lock' ) : __( 'Cloudflare® IP addresses', 'pixelated-origin-lock' ) ); ?></h2>
	<?php Settings::uses_key( (string) $pxol_settings['method'] ) ? View::key_section() : View::ip_section(); ?>
</div>
	<?php if ( Settings::METHOD_BOTH === $pxol_settings['method'] ) : ?>
<div class="pxol-card">
	<h2><?php esc_html_e( 'Cloudflare® IP addresses', 'pixelated-origin-lock' ); ?></h2>
		<?php View::ip_section(); ?>
</div>
	<?php endif; ?>
	<?php View::token_permissions_card(); ?>
<?php endif; ?>

<?php if ( 'server' === $pxol_tab ) : ?>
<div class="pxol-card">
	<h2><?php esc_html_e( 'Server addresses', 'pixelated-origin-lock' ); ?></h2>
	<?php View::form_open( 'pxol_save_settings', array( 'server_ips' ) ); ?>
		<?php View::server_ips_field(); ?>
		<?php submit_button( __( 'Save addresses', 'pixelated-origin-lock' ) ); ?>
	</form>
	<?php View::button( 'pxol_detect', __( 'Check now', 'pixelated-origin-lock' ) ); ?>
</div>
<?php endif; ?>

<?php
if ( 'plugins' === $pxol_tab ) {
	OtherPluginsView::render();
}
?>

<?php if ( 'access' === $pxol_tab ) : ?>
<div class="pxol-card">
	<h2><?php esc_html_e( 'Who can manage this plugin', 'pixelated-origin-lock' ); ?></h2>
	<?php View::form_open( 'pxol_save_settings', array( 'access_roles', 'access_users' ) ); ?>
		<?php View::access_fields(); ?>
		<?php submit_button( __( 'Save access settings', 'pixelated-origin-lock' ) ); ?>
	</form>
	<h3><?php esc_html_e( 'What other administrators see', 'pixelated-origin-lock' ); ?></h3>
	<p><?php esc_html_e( 'Origin Lock stays on their Plugins screen, with "Managed by" and the names of the people and roles chosen here in place of its links. Names come from the first and last name in each profile; login usernames are never shown. They cannot deactivate, update, replace or edit it, or change its automatic updates. Automatic updates still run.', 'pixelated-origin-lock' ); ?></p>
	<p class="description"><?php esc_html_e( 'This works inside WordPress. Someone with access to the server\'s files, the database or WP-CLI can still change the plugin. Keeping the .htaccess rules when the plugin is deactivated (Settings > Deactivation) keeps the site protected even then.', 'pixelated-origin-lock' ); ?></p>
</div>
	<?php View::auto_updates_card(); ?>
<?php endif; ?>

<?php if ( 'alerts' === $pxol_tab ) : ?>
<div class="pxol-card">
	<h2><?php esc_html_e( 'Email alerts', 'pixelated-origin-lock' ); ?></h2>
	<p><?php esc_html_e( 'Alerts go to everyone who can manage this plugin (the users and roles above, or all administrators if none are chosen), at most once every six hours for the same problem. Today that is:', 'pixelated-origin-lock' ); ?>
		<?php
		$pxol_recipients = array_map( static fn( $user ) => $user->display_name, Access::managers() );
		echo '<strong>' . esc_html( $pxol_recipients ? implode( ', ', $pxol_recipients ) : __( 'nobody', 'pixelated-origin-lock' ) ) . '</strong>';
		?>
	</p>
	<?php View::form_open( 'pxol_save_settings', array( 'email_alerts' ) ); ?>
		<p><label><input type="checkbox" name="pxol[email_alerts]" value="1" <?php checked( $pxol_settings['email_alerts'] ); ?>> <?php esc_html_e( 'Email me if the .htaccess rules are removed or changed and the plugin has to put them back', 'pixelated-origin-lock' ); ?></label></p>
		<?php submit_button( __( 'Save alert settings', 'pixelated-origin-lock' ), 'secondary' ); ?>
	</form>
</div>
<?php endif; ?>

<?php if ( 'logging' === $pxol_tab ) : ?>
<div class="pxol-card">
	<h2><?php esc_html_e( 'Logging', 'pixelated-origin-lock' ); ?></h2>
	<?php View::form_open( 'pxol_save_settings', array( 'log_level', 'log_retention_days', 'log_blocked', 'activity_days', 'visitor_ips', 'log_logins', 'login_days' ) ); ?>
		<table class="form-table" role="presentation"><tbody>
			<tr>
				<th scope="row"><label for="pxol-log-level"><?php esc_html_e( 'Detail level', 'pixelated-origin-lock' ); ?></label></th>
				<td>
					<select id="pxol-log-level" name="pxol[log_level]">
						<?php
						$pxol_levels = array(
							Logger::DEBUG   => __( 'Everything (debug, very verbose)', 'pixelated-origin-lock' ),
							Logger::INFO    => __( 'Normal (recommended)', 'pixelated-origin-lock' ),
							Logger::NOTICE  => __( 'Important changes and blocked requests', 'pixelated-origin-lock' ),
							Logger::WARNING => __( 'Warnings and errors only', 'pixelated-origin-lock' ),
							Logger::ERROR   => __( 'Errors only', 'pixelated-origin-lock' ),
						);
						foreach ( $pxol_levels as $pxol_value => $pxol_label ) {
							echo '<option value="' . esc_attr( $pxol_value ) . '" ' . selected( $pxol_settings['log_level'], $pxol_value, false ) . '>' . esc_html( $pxol_label ) . '</option>';
						}
						?>
					</select>
				</td>
			</tr>
			<tr>
				<th scope="row"><label for="pxol-retention"><?php esc_html_e( 'Keep logs for', 'pixelated-origin-lock' ); ?></label></th>
				<td><input type="number" min="1" max="3650" id="pxol-retention" name="pxol[log_retention_days]" value="<?php echo esc_attr( (string) $pxol_settings['log_retention_days'] ); ?>" class="small-text"> <?php esc_html_e( 'days', 'pixelated-origin-lock' ); ?></td>
			</tr>
			<tr>
				<th scope="row"><?php esc_html_e( 'Blocked requests', 'pixelated-origin-lock' ); ?></th>
				<td><label><input type="checkbox" name="pxol[log_blocked]" value="1" <?php checked( $pxol_settings['log_blocked'] ); ?>> <?php echo esc_html( sprintf( /* translators: %d: number per minute */ __( 'Log blocked requests (repeats within a minute are combined, and at most %d new entries a minute, so an attack cannot fill the database; the charts count every blocked request either way)', 'pixelated-origin-lock' ), Logger::BLOCKED_PER_MINUTE ) ); ?></label></td>
			</tr>
			<tr>
				<th scope="row"><label for="pxol-activity-days"><?php esc_html_e( 'Keep Cloudflare® requests for', 'pixelated-origin-lock' ); ?></label></th>
				<td><input type="number" min="7" max="90" id="pxol-activity-days" name="pxol[activity_days]" value="<?php echo esc_attr( (string) $pxol_settings['activity_days'] ); ?>" class="small-text" aria-describedby="pxol-activity-days-help"> <?php esc_html_e( 'days', 'pixelated-origin-lock' ); ?>
					<?php /* translators: %s: number of requests */ ?>
					<p class="description" id="pxol-activity-days-help"><?php echo esc_html( sprintf( __( 'The requests under "Latest" on the Activity tab (7 to 90 days). At most the newest %s are kept, so an attack cannot fill the database.', 'pixelated-origin-lock' ), number_format_i18n( \Pixelated\OriginLock\Cloudflare\EventHistory::LIMIT ) ) ); ?></p></td>
			</tr>
			<tr>
				<th scope="row"><?php esc_html_e( 'Visitors\' IP addresses', 'pixelated-origin-lock' ); ?></th>
				<td><label><input type="checkbox" name="pxol[visitor_ips]" value="1" <?php checked( $pxol_settings['visitor_ips'] ); ?> aria-describedby="pxol-visitor-ips-help"> <?php esc_html_e( 'Keep and show the IP address of requests Cloudflare® stopped, and of logins', 'pixelated-origin-lock' ); ?></label>
					<p class="description" id="pxol-visitor-ips-help"><?php esc_html_e( 'For looking into an attack without leaving WordPress. Shown on the Activity and Trends tabs, only to people who manage Origin Lock, and deleted with the requests and logins they belong to. An IP address is personal data in many countries, so your privacy policy may need to mention it. Turning this off deletes the addresses.', 'pixelated-origin-lock' ); ?></p>
					<?php if ( $pxol_settings['visitor_ips'] && \Pixelated\OriginLock\Cloudflare\Activity::ips_refused() ) : ?>
						<p class="description"><strong><?php esc_html_e( 'Cloudflare® does not supply IP addresses for this domain, so only logins have them. Origin Lock asks again within a week.', 'pixelated-origin-lock' ); ?></strong></p>
					<?php endif; ?></td>
			</tr>
			<tr>
				<th scope="row"><?php esc_html_e( 'Logins', 'pixelated-origin-lock' ); ?></th>
				<td><label><input type="checkbox" name="pxol[log_logins]" value="1" <?php checked( $pxol_settings['log_logins'] ); ?>> <?php esc_html_e( 'Record logins to accounts on this site: the time, account, country and whether it worked', 'pixelated-origin-lock' ); ?></label>
					<p class="description"><?php esc_html_e( 'Helps "Notable events" on the Activity tab tell your own people from attackers. IP addresses are recorded only with the setting above, and names that are not an account here never. Turning this off deletes the record.', 'pixelated-origin-lock' ); ?></p></td>
			</tr>
			<tr>
				<th scope="row"><label for="pxol-login-days"><?php esc_html_e( 'Keep login records for', 'pixelated-origin-lock' ); ?></label></th>
				<td><input type="number" min="1" max="365" id="pxol-login-days" name="pxol[login_days]" value="<?php echo esc_attr( (string) $pxol_settings['login_days'] ); ?>" class="small-text"> <?php esc_html_e( 'days', 'pixelated-origin-lock' ); ?></td>
			</tr>
		</tbody></table>
		<?php submit_button( __( 'Save logging settings', 'pixelated-origin-lock' ) ); ?>
	</form>
</div>
<?php endif; ?>

<?php if ( 'deactivation' === $pxol_tab ) : ?>
<div class="pxol-card">
	<h2><?php esc_html_e( 'When the plugin is deactivated', 'pixelated-origin-lock' ); ?></h2>
	<p><?php esc_html_e( 'Clicking Deactivate on the Plugins screen asks what to do (and offers to pause blocking instead). This choice is the default, and is used for bulk deactivation and WP-CLI. It only applies when blocking is done in .htaccess; blocking inside WordPress always stops when the plugin is off.', 'pixelated-origin-lock' ); ?></p>
	<?php View::form_open( 'pxol_save_settings', array( 'on_deactivate' ) ); ?>
		<p><label><input type="radio" name="pxol[on_deactivate]" value="<?php echo esc_attr( Settings::ON_DEACTIVATE_REMOVE ); ?>" <?php checked( $pxol_settings['on_deactivate'], Settings::ON_DEACTIVATE_REMOVE ); ?>> <?php esc_html_e( 'Stop blocking: remove the .htaccess rules (recommended, so deactivating is always a way back in)', 'pixelated-origin-lock' ); ?></label></p>
		<p><label><input type="radio" name="pxol[on_deactivate]" value="<?php echo esc_attr( Settings::ON_DEACTIVATE_KEEP ); ?>" <?php checked( $pxol_settings['on_deactivate'], Settings::ON_DEACTIVATE_KEEP ); ?>> <?php esc_html_e( 'Keep blocking: leave the .htaccess rules in place. While the plugin is off, the key is not changed, the IP list is not updated and the wp-config.php emergency switch does not work.', 'pixelated-origin-lock' ); ?></label></p>
		<?php submit_button( __( 'Save', 'pixelated-origin-lock' ), 'secondary' ); ?>
	</form>
</div>
<?php endif; ?>

<?php if ( 'htaccess' === $pxol_tab ) : ?>
<div class="pxol-card">
	<h2><?php esc_html_e( '.htaccess', 'pixelated-origin-lock' ); ?></h2>
	<?php $pxol_ht = Htaccess::status(); ?>
	<p><?php echo esc_html( sprintf( /* translators: 1: file path, 2: status */ __( 'File: %1$s — %2$s', 'pixelated-origin-lock' ), $pxol_ht['path'], View::htaccess_label( $pxol_ht ) ) ); ?></p>
	<?php if ( $pxol_ht['supported'] ) : ?>
		<p><?php esc_html_e( 'These are the rules the plugin writes (or would write) at the top of .htaccess. You can also paste them in yourself if the file cannot be edited by WordPress.', 'pixelated-origin-lock' ); ?></p>
		<?php
		if ( Settings::uses_key( (string) $pxol_settings['method'] ) && ! KeyManager::has_key() ) {
			echo '<p class="description">' . esc_html__( 'Create a key first to see the rules.', 'pixelated-origin-lock' ) . '</p>';
		} else {
			$pxol_file    = file_exists( Htaccess::path() ) ? (string) file_get_contents( Htaccess::path() ) : ''; // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Local file.
			$pxol_written = Htaccess::current_block( $pxol_file );
			$pxol_rules   = Configurator::block( $pxol_settings );
			if ( null !== $pxol_written && Htaccess::contains_rules( $pxol_written, $pxol_rules ) ) {
				/* translators: %s: ISO 8601 date and time */
				echo '<p class="description">' . esc_html( sprintf( __( 'Currently in .htaccess, last updated %s (site time).', 'pixelated-origin-lock' ), Htaccess::last_updated( $pxol_file ) ) ) . '</p>';
				View::code_block( $pxol_written );
			} else {
				echo '<p class="description">' . esc_html__( 'Not currently in .htaccess. The "Last updated" line is added when the rules are written.', 'pixelated-origin-lock' ) . '</p>';
				View::code_block( $pxol_rules );
			}
		}
		if ( $pxol_ht['has_backup'] ) {
			View::button( 'pxol_restore_htaccess', __( 'Restore .htaccess from backup', 'pixelated-origin-lock' ), 'secondary', array(), true );
		}
		?>
	<?php else : ?>
		<p><?php esc_html_e( 'Your server does not use .htaccess. For the strongest protection on Nginx, ask your host to add this inside the site\'s server { } block:', 'pixelated-origin-lock' ); ?></p>
		<?php
		View::code_block( Rules::nginx( $pxol_settings['method'], $pxol_settings['header_name'], KeyManager::active() ? KeyManager::active() : 'YOUR-KEY', IpRanges::all(), $pxol_settings['server_ips'] ) );
		echo '<p class="description">' . esc_html__( 'Note: Nginx rules cannot follow automatic key changes. Use a manual key if you add the key rule to Nginx.', 'pixelated-origin-lock' ) . '</p>';
		?>
	<?php endif; ?>
</div>
	<?php View::htaccess_debug_card(); ?>
<?php endif; ?>

<?php if ( 'transfer' === $pxol_tab ) : ?>
	<?php TransferView::render(); ?>
<?php endif; ?>
