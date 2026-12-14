<?php
/**
 * Options explained.
 *
 * @package Pixelated\OriginLock
 */

namespace Pixelated\OriginLock\Admin;

defined( 'ABSPATH' ) || exit;

$pxol_recommend = Guide::recommend();
$pxol_options   = Guide::options();
$pxol_groups    = array(
	__( 'How Cloudflare traffic is recognised', 'pixelated-origin-lock' ) => array( 'method_key', 'method_ip' ),
	__( 'Where requests are blocked', 'pixelated-origin-lock' ) => array( 'layer_htaccess', 'layer_php' ),
	__( 'How the key is managed', 'pixelated-origin-lock' ) => array( 'source_api', 'source_manual' ),
	__( 'Modes', 'pixelated-origin-lock' ) => array( 'mode_monitor', 'mode_enforce' ),
);
?>
<h1><?php esc_html_e( 'Options explained', 'pixelated-origin-lock' ); ?></h1>

<div class="pxol-card">
	<h2><?php esc_html_e( 'Recommended for this server', 'pixelated-origin-lock' ); ?></h2>
	<ul class="ul-disc">
		<?php foreach ( $pxol_recommend['reasons'] as $pxol_reason ) : ?>
			<li><?php echo esc_html( $pxol_reason ); ?></li>
		<?php endforeach; ?>
	</ul>
</div>

<?php foreach ( $pxol_groups as $pxol_heading => $pxol_keys ) : ?>
	<div class="pxol-card">
		<h2><?php echo esc_html( $pxol_heading ); ?></h2>
		<?php foreach ( $pxol_keys as $pxol_key ) : ?>
			<div class="pxol-choice">
				<h3><?php echo esc_html( $pxol_options[ $pxol_key ]['title'] ); ?></h3>
				<?php View::explain( $pxol_options[ $pxol_key ] ); ?>
			</div>
		<?php endforeach; ?>
	</div>
<?php endforeach; ?>

<div class="pxol-card">
	<h2><?php esc_html_e( 'Server addresses', 'pixelated-origin-lock' ); ?></h2>
	<p><?php esc_html_e( 'WordPress regularly calls itself: to run scheduled tasks (wp-cron), for Site Health checks and for some backup and caching plugins. When your domain points to Cloudflare these calls usually go out through Cloudflare and back, and pass the check normally. But many hosts route them straight to the server, in which case they come from the server\'s own address without the key. Those addresses are therefore always allowed. Only add addresses you trust: anything listed skips the check completely.', 'pixelated-origin-lock' ); ?></p>
</div>

<div class="pxol-card">
	<h2><?php esc_html_e( 'LiteSpeed "Use Client IP in Header"', 'pixelated-origin-lock' ); ?></h2>
	<p><?php esc_html_e( 'When this LiteSpeed setting is on (and the same applies to Apache\'s mod_remoteip and mod_cloudflare, and to servers behind a load balancer), the server replaces the connecting Cloudflare address with the visitor\'s real address before .htaccess or WordPress see it. Logs and security plugins see real visitor IPs, which is good, but nothing on the server can still tell that the request came from Cloudflare by its address. The plugin detects this and turns the IP option off, explaining why. The secret header option is unaffected.', 'pixelated-origin-lock' ); ?></p>
</div>

<div class="pxol-card">
	<h2><?php esc_html_e( 'Going further', 'pixelated-origin-lock' ); ?></h2>
	<?php foreach ( Guide::extras() as $pxol_extra ) : ?>
		<h3><?php echo esc_html( $pxol_extra['title'] ); ?></h3>
		<p><?php echo esc_html( $pxol_extra['text'] ); ?></p>
	<?php endforeach; ?>
</div>
