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
 *
 * An "extra" (Account WAF) covers the whole Cloudflare account and only
 * adds detail, so it is never reported as missing or pre-filled in the
 * "Create token" link: people add it if they want it.
 */
final class TokenPermissions {

	public const ANCHOR = 'pxol-permissions';

	public const OK      = 'ok';
	public const MISSING = 'missing';
	public const UNKNOWN = 'unknown';
	public const NOT_SET = 'not_added';

	/**
	 * Every permission, required ones first.
	 *
	 * @return array<int, array{key: string, name: string, group: string, row: string, level: string, required: bool, purpose: string, status: string, extra: bool}>
	 */
	public static function all(): array {
		$connected = Connector::connected();
		$security  = SecurityChecks::last();
		$ssl       = SslMode::last();
		$activity  = Activity::last();
		$tags      = RuleTags::last();
		$tags      = $tags ? self::status( (string) ( $tags['error'] ?? '' ) ) : self::UNKNOWN;

		// Zone Settings is read by both the SSL/TLS mode check and the security checks: the latest read counts.
		$settings = array();
		if ( $ssl ) {
			$settings[ (int) $ssl['time'] ] = (string) ( $ssl['error'] ?? '' );
		}
		if ( $security && empty( $security['error'] ) ) {
			$settings[ (int) $security['time'] ] = (string) ( $security['settings_error'] ?? '' );
		}
		krsort( $settings );

		// Each permission as Cloudflare's token form shows it: the section, the row and the box to tick.
		$list = array(
			array( 'zone', 'DNS & Zones', 'Zone', 'Read', true, __( 'Finds this domain in your Cloudflare® account.', 'pixelated-origin-lock' ), $connected ? self::OK : self::UNKNOWN ),
			array( 'zone_transform_rules', 'Rules & Configuration', 'Transform Rules', 'Edit', true, __( 'Puts the secret key in the Cloudflare® rule that adds it to every request, and replaces it when the key changes.', 'pixelated-origin-lock' ), $connected ? self::OK : self::UNKNOWN ),
			array( 'zone_settings', 'DNS & Zones', 'Zone Settings', 'Read', false, __( 'Reads the SSL/TLS mode and the HTTPS settings for the connection card and the security checks.', 'pixelated-origin-lock' ), $settings ? self::status( (string) reset( $settings ) ) : self::UNKNOWN ),
			array( 'analytics', 'Analytics & Logs', 'Analytics', 'Read', false, __( 'Shows what Cloudflare® blocked (Cloudflare® activity) and looks up Ray ID™ values.', 'pixelated-origin-lock' ), $activity ? self::status( (string) ( $activity['error'] ?? '' ) ) : self::UNKNOWN ),
			array( 'zone_waf', 'App Security', 'Zone WAF', 'Read', false, __( 'Checks whether a custom security rule protects the WordPress login page.', 'pixelated-origin-lock' ), $security && empty( $security['error'] ) ? self::status( (string) ( $security['rules_error'] ?? '' ) ) : self::UNKNOWN ),
			array( 'zone_security_center_insights', 'App Security', 'Zone Security Center Insights', 'Read', false, __( 'Reads the security findings Cloudflare® has for the domain (Security Insights).', 'pixelated-origin-lock' ), $security && empty( $security['error'] ) ? self::status( (string) ( $security['insights_error'] ?? '' ) ) : self::UNKNOWN ),
			array( 'account_waf', 'App Security', 'Account WAF', 'Read', false, __( 'Adds the Cloudflare® tags (such as "WordPress") to managed rules under Top rules. It covers your whole Cloudflare® account, not only this domain, so it is not part of the normal setup.', 'pixelated-origin-lock' ), self::MISSING === $tags ? self::NOT_SET : $tags, true ),
		);
		return array_map(
			static fn( $p ) => array(
				'key'      => $p[0],
				'name'     => $p[1] . ' > ' . $p[2] . ' > ' . $p[3],
				'group'    => $p[1],
				'row'      => $p[2],
				'level'    => $p[3],
				'required' => $p[4],
				'purpose'  => $p[5],
				'status'   => $p[6],
				'extra'    => $p[7] ?? false,
			),
			$list
		);
	}

	/**
	 * A permission's name as the token form shows it, such as
	 * "Analytics & Logs > Analytics > Read".
	 *
	 * @param string $key Permission key.
	 */
	public static function name( string $key ): string {
		foreach ( self::all() as $permission ) {
			if ( $key === $permission['key'] ) {
				return $permission['name'];
			}
		}
		return $key;
	}

	/**
	 * Permissions the token is known to lack.
	 *
	 * @return array<int, array{key: string, name: string, group: string, row: string, level: string, required: bool, purpose: string, status: string, extra: bool}>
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
			self::NOT_SET => __( 'Not added', 'pixelated-origin-lock' ),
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
