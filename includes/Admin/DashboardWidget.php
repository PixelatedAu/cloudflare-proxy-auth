<?php
/**
 * WordPress dashboard widget.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock\Admin;

use Pixelated\OriginLock\Access;
use Pixelated\OriginLock\Cloudflare\Connector;
use Pixelated\OriginLock\Health;
use Pixelated\OriginLock\KeyManager;
use Pixelated\OriginLock\Logger;
use Pixelated\OriginLock\Notifier;
use Pixelated\OriginLock\Settings;

/**
 * Shows the protection status on the main WordPress dashboard: in detail
 * for people who manage the plugin, as a simple yes/no for everyone else.
 */
final class DashboardWidget {

	/**
	 * Hook up.
	 */
	public static function register(): void {
		add_action( 'wp_dashboard_setup', array( self::class, 'add' ) );
	}

	/**
	 * Add the widget for people allowed to see it.
	 */
	public static function add(): void {
		/**
		 * Filters the capability needed to see the status widget (managers always see it).
		 *
		 * @param string $capability Capability.
		 */
		$capability = (string) apply_filters( 'pxol_dashboard_widget_capability', 'edit_posts' );
		if ( ! Access::current_user_can() && ! current_user_can( $capability ) ) {
			return;
		}
		wp_add_dashboard_widget( 'pxol_status', __( 'Origin Lock for Cloudflare®', 'pixelated-origin-lock' ), array( self::class, 'render' ) );
	}

	/**
	 * Widget body.
	 */
	public static function render(): void {
		$health = Health::check();
		self::styles();
		echo '<div class="pxol-widget">';
		self::headline( $health['ok'] );
		echo '<p>' . esc_html( $health['message'] ) . '</p>';
		if ( Access::current_user_can() ) {
			self::verbose( $health );
		} elseif ( Access::viewer() ) {
			self::for_viewer( $health );
		} else {
			self::basic( $health );
		}
		echo '</div>';
	}

	/**
	 * Green tick or red cross with a short statement.
	 *
	 * @param bool $ok Protected.
	 */
	private static function headline( bool $ok ): void {
		printf(
			'<p class="pxol-widget-head %1$s"><span class="dashicons dashicons-%2$s" aria-hidden="true"></span> <strong>%3$s</strong></p>',
			$ok ? 'is-ok' : 'is-bad',
			$ok ? 'yes-alt' : 'dismiss',
			esc_html( $ok ? __( 'Protected by Cloudflare®', 'pixelated-origin-lock' ) : __( 'Not properly protected by Cloudflare®', 'pixelated-origin-lock' ) )
		);
	}

	/**
	 * For people who cannot manage the plugin.
	 *
	 * @param array<string, mixed> $health   Health::check().
	 * @param string               $managers Who manages the plugin, named for other administrators; '' for "the site administrator".
	 */
	private static function basic( array $health, string $managers = '' ): void {
		if ( $health['ok'] ) {
			return;
		}
		if ( $health['deliberate'] ) {
			/* translators: %s: who manages the plugin, e.g. "Jane Citizen" */
			echo '<p class="description">' . esc_html( '' !== $managers ? sprintf( __( 'This was set by %s.', 'pixelated-origin-lock' ), $managers ) : __( 'This was set by the site administrator.', 'pixelated-origin-lock' ) ) . '</p>';
			return;
		}
		$told = Notifier::protection_problem( (string) $health['message'], (array) $health['problems'] );
		if ( '' !== $managers ) {
			/* translators: %s: who manages the plugin, e.g. "Jane Citizen" */
			$text = $told ? sprintf( __( 'An email about it has been sent to %s.', 'pixelated-origin-lock' ), $managers ) : sprintf( __( 'Please let %s know.', 'pixelated-origin-lock' ), $managers );
		} else {
			$text = $told ? __( 'The site administrator has been notified.', 'pixelated-origin-lock' ) : __( 'Please let the site administrator know.', 'pixelated-origin-lock' );
		}
		echo '<p class="description">' . esc_html( $text ) . '</p>';
	}

	/**
	 * For administrators who do not manage the plugin: what was blocked,
	 * who manages it, and the read-only Cloudflare activity page.
	 *
	 * @param array<string, mixed> $health Health::check().
	 */
	private static function for_viewer( array $health ): void {
		self::basic( $health, Access::managers_label() );
		echo '<table class="widefat striped"><tbody>';
		foreach ( self::block_rows() as $name => $value ) {
			echo '<tr><th>' . esc_html( $name ) . '</th><td>' . esc_html( (string) $value ) . '</td></tr>';
		}
		echo '</tbody></table>';
		BlocksChart::render();
		/* translators: %s: who manages the plugin, e.g. "Jane Citizen and Editor (role)" */
		echo '<p class="description pxol-managed-by">' . esc_html( sprintf( __( 'Origin Lock is managed by %s.', 'pixelated-origin-lock' ), Access::managers_label() ) ) . '</p>';
		echo '<p class="pxol-widget-links"><a class="button" href="' . esc_url( Admin::url( Admin::PAGE_ACTIVITY ) ) . '">' . esc_html__( 'Cloudflare® activity', 'pixelated-origin-lock' ) . '</a></p>';
	}

	/**
	 * Blocked in the last 24 hours: by Origin Lock, and by Cloudflare when known.
	 *
	 * @return array<string, string>
	 */
	private static function block_rows(): array {
		$rows           = array();
		$label          = Settings::MODE_ENFORCE === Settings::get( 'mode' ) ? __( 'Blocked in the last 24 hours', 'pixelated-origin-lock' ) : __( 'Would have been blocked (24 hours)', 'pixelated-origin-lock' );
		$rows[ $label ] = number_format_i18n( Logger::count_since( Logger::CH_ENFORCEMENT, time() - DAY_IN_SECONDS ) );
		$activity       = \Pixelated\OriginLock\Cloudflare\Activity::last();
		if ( $activity && is_array( $activity['day'] ?? null ) ) {
			$rows[ __( 'Blocked by Cloudflare® (24 hours)', 'pixelated-origin-lock' ) ] = number_format_i18n( (int) $activity['day']['blocked'] );
		}
		return $rows;
	}

	/**
	 * For people who manage the plugin.
	 *
	 * @param array<string, mixed> $health Health::check().
	 */
	private static function verbose( array $health ): void {
		$settings = Settings::all();
		$options  = Guide::options();
		if ( $health['problems'] ) {
			echo '<ul class="pxol-widget-problems">';
			foreach ( $health['problems'] as $problem ) {
				echo '<li><span class="dashicons dashicons-warning" aria-hidden="true"></span> ' . esc_html( $problem ) . '</li>';
			}
			echo '</ul>';
		}

		$rows = array(
			__( 'Method', 'pixelated-origin-lock' )      => $options[ 'method_' . $settings['method'] ]['title'],
			__( 'Blocking in', 'pixelated-origin-lock' ) => $options[ 'layer_' . $settings['layer'] ]['title'],
		);
		if ( Settings::uses_key( (string) $settings['method'] ) ) {
			$keys = KeyManager::state();
			if ( ! KeyManager::has_key() ) {
				$rows[ __( 'Key', 'pixelated-origin-lock' ) ] = __( 'Not created yet', 'pixelated-origin-lock' );
			} elseif ( Settings::KEY_SOURCE_API === $settings['key_source'] ) {
				$rows[ __( 'Key', 'pixelated-origin-lock' ) ] = $keys['rotated_at']
					/* translators: %s: time since, e.g. "3 hours" */
					? sprintf( __( 'Automatic, last changed %s ago', 'pixelated-origin-lock' ), human_time_diff( (int) $keys['rotated_at'] ) )
					: __( 'Automatic', 'pixelated-origin-lock' );
				$rows[ __( 'Cloudflare®', 'pixelated-origin-lock' ) ] = Connector::connected()
					/* translators: %s: domain */
					? sprintf( __( 'Connected (%s)', 'pixelated-origin-lock' ), $settings['cf_zone_name'] )
					: __( 'Not connected', 'pixelated-origin-lock' );
			} else {
				$rows[ __( 'Key', 'pixelated-origin-lock' ) ] = __( 'Managed by hand', 'pixelated-origin-lock' );
			}
		}
		$rows     = array_merge( $rows, self::block_rows() );
		$activity = \Pixelated\OriginLock\Cloudflare\Activity::last();

		$certificate = \Pixelated\OriginLock\Cloudflare\OriginCertificate::last();
		if ( $certificate ) {
			$rows[ __( 'Origin certificate', 'pixelated-origin-lock' ) ] = \Pixelated\OriginLock\Cloudflare\OriginCertificate::summary( $certificate );
		}
		$ssl_mode = \Pixelated\OriginLock\Cloudflare\SslMode::last();
		if ( $ssl_mode && '' !== (string) ( $ssl_mode['value'] ?? '' ) ) {
			$rows[ __( 'Cloudflare® SSL/TLS mode', 'pixelated-origin-lock' ) ] = \Pixelated\OriginLock\Cloudflare\SslMode::label( (string) $ssl_mode['value'] );
		}

		echo '<table class="widefat striped"><tbody>';
		foreach ( $rows as $name => $value ) {
			echo '<tr><th>' . esc_html( $name ) . '</th><td>' . esc_html( (string) $value ) . '</td></tr>';
		}
		echo '</tbody></table>';
		BlocksChart::render();
		echo '<p class="pxol-widget-links"><a class="button" href="' . esc_url( Admin::url( Admin::PAGE_DASHBOARD ) ) . '">' . esc_html__( 'Open Origin Lock', 'pixelated-origin-lock' ) . '</a> <a href="' . esc_url( Admin::url( Admin::PAGE_LOGS ) ) . '">' . esc_html__( 'View the log', 'pixelated-origin-lock' ) . '</a>' . ( $activity ? ' | <a href="' . esc_url( Admin::url( Admin::PAGE_ACTIVITY ) ) . '">' . esc_html__( 'Cloudflare® activity', 'pixelated-origin-lock' ) . '</a>' : '' ) . '</p>';
	}

	/**
	 * A few styles (the plugin's stylesheet only loads on its own pages).
	 */
	private static function styles(): void {
		echo '<style>.pxol-widget-head{font-size:15px;display:flex;align-items:center;gap:6px;margin-top:4px}.pxol-widget-head .dashicons{font-size:26px;width:26px;height:26px}.pxol-widget-head.is-ok .dashicons{color:#008a20}.pxol-widget-head.is-bad .dashicons{color:#d63638}.pxol-widget table th{width:45%;font-weight:600}.pxol-widget-problems li{display:flex;gap:4px}.pxol-widget-problems .dashicons{color:#dba617}' . BlocksChart::styles() . '</style>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Fixed CSS.
	}
}
