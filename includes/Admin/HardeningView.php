<?php
/**
 * Settings > Hardening.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock\Admin;

use Pixelated\OriginLock\Integrations\Integration;
use Pixelated\OriginLock\Integrations\Report;

/**
 * Shows the security plugins and outside tools Origin Lock recognises, and
 * whether they work well behind Cloudflare. Read-only.
 */
final class HardeningView {

	/**
	 * The whole tab.
	 */
	public static function render(): void {
		$report   = Report::build( $_SERVER ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Read-only; addresses are validated and compared, never shown.
		$security = array_filter( $report['plugins'], static fn( $p ) => Integration::TOOL !== $p['kind'] );
		$tools    = array_filter( $report['plugins'], static fn( $p ) => Integration::TOOL === $p['kind'] );

		echo '<div class="pxol-card pxol-wide"><h2>' . esc_html__( 'Working with your security plugins', 'pixelated-origin-lock' ) . '</h2>';
		echo '<p>' . esc_html__( 'Origin Lock is not a complete security plugin. It makes the most of Cloudflare® and works alongside plugins that scan files, limit logins or add two-factor authentication, so keep yours. This page checks that they work well together. It only reads their settings and changes nothing.', 'pixelated-origin-lock' ) . '</p>';
		echo '<h3>' . esc_html__( 'Visitor addresses', 'pixelated-origin-lock' ) . '</h3>';
		self::items( $report['server'] );
		if ( ! $security ) {
			echo '<h3>' . esc_html__( 'Security plugins', 'pixelated-origin-lock' ) . '</h3>';
			echo '<p>' . esc_html__( 'None that Origin Lock recognises. It knows Wordfence, Kadence Security, Limit Login Attempts Reloaded, All-In-One Security (AIOS) and Really Simple Security. Others may work perfectly well; Origin Lock just cannot check them.', 'pixelated-origin-lock' ) . '</p>';
		}
		foreach ( $security as $plugin ) {
			self::plugin( $plugin );
		}
		echo '</div>';

		echo '<div class="pxol-card pxol-wide"><h2>' . esc_html__( 'Outside tools and apps', 'pixelated-origin-lock' ) . '</h2>';
		echo '<p>' . esc_html__( 'Services that sign in to this site or manage it from elsewhere. Origin Lock does not hold them back as long as they reach the site through Cloudflare®.', 'pixelated-origin-lock' ) . '</p>';
		if ( ! $tools ) {
			echo '<p>' . esc_html__( 'ManageWP, MainWP and Jetpack are not active on this site.', 'pixelated-origin-lock' ) . '</p>';
		}
		foreach ( $tools as $plugin ) {
			self::plugin( $plugin );
		}
		self::application_passwords( $report['application_passwords'] );
		echo '</div>';
	}

	/**
	 * One plugin.
	 *
	 * @param array<string, mixed> $plugin From Report::build().
	 */
	private static function plugin( array $plugin ): void {
		echo '<h3>' . esc_html( trim( $plugin['name'] . ' ' . $plugin['version'] ) );
		if ( null !== $plugin['connected'] ) {
			echo ' <span class="pxol-badge ' . ( $plugin['connected'] ? 'pxol-badge-good' : 'pxol-badge-off' ) . '">' . esc_html( $plugin['connected'] ? __( 'Connected', 'pixelated-origin-lock' ) : __( 'Not connected', 'pixelated-origin-lock' ) ) . '</span>';
		}
		echo '</h3>';
		if ( $plugin['items'] ) {
			self::items( $plugin['items'] );
		} elseif ( ! $plugin['needs'] ) {
			echo '<p>' . esc_html__( 'Nothing to report.', 'pixelated-origin-lock' ) . '</p>';
		}
		if ( $plugin['needs'] ) {
			echo '<p>' . esc_html__( 'It relies on:', 'pixelated-origin-lock' ) . '</p><ul class="ul-disc">';
			foreach ( $plugin['needs'] as $need ) {
				echo '<li>' . esc_html( $need['label'] . ': ' . $need['reason'] ) . '</li>';
			}
			echo '</ul>';
		}
	}

	/**
	 * A table of items.
	 *
	 * @param array<int, array<string, string>> $items Items.
	 */
	private static function items( array $items ): void {
		$badges = array(
			Report::LOOK        => 'pxol-badge-warn',
			Report::INFO        => 'pxol-badge-info',
			Report::OK          => 'pxol-badge-good',
			Report::NOT_CHECKED => 'pxol-badge-off',
		);
		echo '<table class="widefat striped pxol-checks"><tbody>';
		foreach ( $items as $item ) {
			echo '<tr><td class="pxol-nowrap"><span class="pxol-badge ' . esc_attr( $badges[ $item['status'] ] ?? 'pxol-badge-off' ) . '">' . esc_html( Report::status_label( $item['status'] ) ) . '</span></td>';
			echo '<td><strong>' . esc_html( $item['title'] ) . '</strong><br>' . esc_html( $item['meaning'] );
			if ( '' !== $item['fix'] ) {
				echo '<br>' . View::place_links( esc_html( $item['fix'] ) ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Escaped; place_links() only adds escaped links.
			}
			if ( '' !== $item['url'] && '' !== $item['url_label'] ) {
				echo '<br><a href="' . esc_url( $item['url'] ) . '">' . esc_html( $item['url_label'] ) . '</a>';
			}
			echo '</td></tr>';
		}
		echo '</tbody></table>';
	}

	/**
	 * Application passwords.
	 *
	 * @param array{available: bool, supported: bool, people: int} $passwords From Report::build().
	 */
	private static function application_passwords( array $passwords ): void {
		echo '<h3>' . esc_html__( 'Application passwords', 'pixelated-origin-lock' ) . '</h3><p>';
		if ( ! $passwords['supported'] ) {
			esc_html_e( 'Not available, because WordPress does not see this site as using HTTPS. The WordPress mobile app and AI or MCP connections cannot sign in with one.', 'pixelated-origin-lock' );
		} elseif ( ! $passwords['available'] ) {
			esc_html_e( 'Turned off on this site, so the WordPress mobile app and AI or MCP connections cannot sign in with one.', 'pixelated-origin-lock' );
		} elseif ( ! $passwords['people'] ) {
			esc_html_e( 'Nobody has one. The WordPress mobile app and AI or MCP connections use them to sign in.', 'pixelated-origin-lock' );
		} else {
			/* translators: %s: number of people */
			echo esc_html( sprintf( _n( '%s person has at least one. The WordPress mobile app and AI or MCP connections use them to sign in, without the login page. Each person can see and revoke their own on their profile page.', '%s people have at least one. The WordPress mobile app and AI or MCP connections use them to sign in, without the login page. Each person can see and revoke their own on their profile page.', $passwords['people'], 'pixelated-origin-lock' ), number_format_i18n( $passwords['people'] ) ) );
		}
		echo '</p>';
	}
}
