<?php
/**
 * The API token's permissions: what each is for and whether it works.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock\Cloudflare;

use Pixelated\OriginLock\Admin\Admin;

/**
 * One list of the token's permissions, used by the "Token permissions"
 * section (Settings > Key and Cloudflare). Every message about a missing
 * permission links there instead of giving its own steps. Whether an
 * optional permission works comes from the last read that needed it.
 */
final class TokenPermissions {

	public const ANCHOR = 'pxol-permissions';

	public const OK      = 'ok';
	public const MISSING = 'missing';
	public const UNKNOWN = 'unknown';

	/**
	 * Every permission, required ones first.
	 *
	 * @return array<int, array{key: string, name: string, search: string, required: bool, purpose: string, status: string}>
	 */
	public static function all(): array {
		$connected = Connector::connected();
		$security  = SecurityChecks::last();
		$ssl       = SslMode::last();
		$activity  = Activity::last();

		// Zone Settings is read by both the SSL/TLS mode check and the security checks: the latest read counts.
		$settings = array();
		if ( $ssl ) {
			$settings[ (int) $ssl['time'] ] = (string) ( $ssl['error'] ?? '' );
		}
		if ( $security && empty( $security['error'] ) ) {
			$settings[ (int) $security['time'] ] = (string) ( $security['settings_error'] ?? '' );
		}
		krsort( $settings );

		$list = array(
			array( 'zone', 'Zone > Zone > Read', 'Zone', true, __( 'Finds this domain in your Cloudflare® account.', 'pixelated-origin-lock' ), $connected ? self::OK : self::UNKNOWN ),
			array( 'zone_transform_rules', 'Zone > Transform Rules > Edit', 'Transform Rules', true, __( 'Puts the secret key in the Cloudflare® rule that adds it to every request, and replaces it when the key changes.', 'pixelated-origin-lock' ), $connected ? self::OK : self::UNKNOWN ),
			array( 'zone_settings', 'Zone > Zone Settings > Read', 'Zone Settings', false, __( 'Reads the SSL/TLS mode and the HTTPS settings for the connection card and the security checks.', 'pixelated-origin-lock' ), $settings ? self::status( (string) reset( $settings ) ) : self::UNKNOWN ),
			array( 'analytics', 'Zone > Analytics > Read', 'Analytics', false, __( 'Shows what Cloudflare® blocked (Cloudflare® activity) and looks up Ray ID™ values.', 'pixelated-origin-lock' ), $activity ? self::status( (string) ( $activity['error'] ?? '' ) ) : self::UNKNOWN ),
			array( 'zone_waf', 'Zone > Zone WAF > Read', 'Zone WAF', false, __( 'Checks whether a custom security rule protects the WordPress login page.', 'pixelated-origin-lock' ), $security && empty( $security['error'] ) ? self::status( (string) ( $security['rules_error'] ?? '' ) ) : self::UNKNOWN ),
			array( 'zone_security_center_insights', 'Zone > Security Center Insights > Read', 'Security Center Insights', false, __( 'Reads the security findings Cloudflare® has for the domain (Security Insights).', 'pixelated-origin-lock' ), $security && empty( $security['error'] ) ? self::status( (string) ( $security['insights_error'] ?? '' ) ) : self::UNKNOWN ),
		);
		return array_map(
			static fn( $p ) => array(
				'key'      => $p[0],
				'name'     => $p[1],
				'search'   => $p[2],
				'required' => $p[3],
				'purpose'  => $p[4],
				'status'   => $p[5],
			),
			$list
		);
	}

	/**
	 * Permissions the token is known to lack.
	 *
	 * @return array<int, array{key: string, name: string, search: string, required: bool, purpose: string, status: string}>
	 */
	public static function missing(): array {
		return array_values( array_filter( self::all(), static fn( $p ) => self::MISSING === $p['status'] ) );
	}

	/**
	 * Status from a read's error kind.
	 *
	 * @param string $error '' when the read worked, 'no_permission', or another failure.
	 */
	private static function status( string $error ): string {
		if ( '' === $error ) {
			return self::OK;
		}
		return 'no_permission' === $error ? self::MISSING : self::UNKNOWN;
	}

	/**
	 * Label of a status.
	 *
	 * @param string $status Status.
	 */
	public static function status_label( string $status ): string {
		$labels = array(
			self::OK      => __( 'Working', 'pixelated-origin-lock' ),
			self::MISSING => __( 'Missing', 'pixelated-origin-lock' ),
			self::UNKNOWN => __( 'Not checked yet', 'pixelated-origin-lock' ),
		);
		return $labels[ $status ] ?? $status;
	}

	/**
	 * Address of the "Token permissions" section.
	 */
	public static function url(): string {
		return Admin::url( Admin::PAGE_SETTINGS, array( 'tab' => 'key' ) ) . '#' . self::ANCHOR;
	}

	/**
	 * Link to the "Token permissions" section.
	 *
	 * @param string $label Link text; defaults to "How to add the permission".
	 */
	public static function link( string $label = '' ): string {
		return '<a href="' . esc_url( self::url() ) . '">' . esc_html( '' !== $label ? $label : __( 'How to add the permission', 'pixelated-origin-lock' ) ) . '</a>';
	}
}
