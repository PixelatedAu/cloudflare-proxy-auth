<?php
/**
 * Direct links into the Cloudflare dashboard.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock\Cloudflare;

/**
 * Cloudflare's dashboard accepts links of the form
 * https://dash.cloudflare.com/?to=/:account/:zone/<page>; it fills in the
 * account and asks which domain when there is more than one. All links live
 * here so they can be corrected in one place if Cloudflare moves a page.
 */
final class DashboardLinks {

	public const TRANSFORM_RULES = 'transform_rules';
	public const API_TOKENS      = 'api_tokens';
	public const DNS             = 'dns';
	public const OVERVIEW        = 'overview';
	public const SSL_TLS         = 'ssl_tls';
	public const ORIGIN_CERTS    = 'origin_certs';
	public const SSL_TLS_CONFIG  = 'ssl_tls_config';
	public const SECURITY_EVENTS = 'security_events';
	public const SECURITY        = 'security';
	public const SECURITY_RULES  = 'security_rules';
	public const SECURITY_CONFIG = 'security_settings';
	public const EDGE_CERTS      = 'edge_certificates';

	/**
	 * All links.
	 *
	 * @return array<string, string>
	 */
	public static function all(): array {
		$links = array(
			self::TRANSFORM_RULES => 'https://dash.cloudflare.com/?to=/:account/:zone/rules/transform-rules',
			self::API_TOKENS      => 'https://dash.cloudflare.com/profile/api-tokens',
			self::DNS             => 'https://dash.cloudflare.com/?to=/:account/:zone/dns',
			self::OVERVIEW        => 'https://dash.cloudflare.com/?to=/:account/:zone',
			self::SSL_TLS         => 'https://dash.cloudflare.com/?to=/:account/:zone/ssl-tls',
			self::ORIGIN_CERTS    => 'https://dash.cloudflare.com/?to=/:account/:zone/ssl-tls/origin',
			self::SSL_TLS_CONFIG  => 'https://dash.cloudflare.com/?to=/:account/:zone/ssl-tls/configuration',
			self::SECURITY_EVENTS => 'https://dash.cloudflare.com/?to=/:account/:zone/security/analytics/events',
			self::SECURITY        => 'https://dash.cloudflare.com/?to=/:account/:zone/security',
			self::SECURITY_RULES  => 'https://dash.cloudflare.com/?to=/:account/:zone/security/security-rules',
			self::SECURITY_CONFIG => 'https://dash.cloudflare.com/?to=/:account/:zone/security/settings',
			self::EDGE_CERTS      => 'https://dash.cloudflare.com/?to=/:account/:zone/ssl-tls/edge-certificates',
		);
		/**
		 * Filters the Cloudflare dashboard links used in instructions.
		 *
		 * @param array<string, string> $links Link key => URL.
		 */
		return (array) apply_filters( 'pxol_cloudflare_dashboard_links', $links );
	}

	/**
	 * One link, or '' if unknown.
	 *
	 * @param string $key Link key.
	 */
	public static function url( string $key ): string {
		return (string) ( self::all()[ $key ] ?? '' );
	}

	/**
	 * One request in Cloudflare's Security Events, filtered by its Ray ID
	 * (the dashboard's own ray-id filter). Needs the account ID and domain
	 * name; without them, Security Events itself.
	 *
	 * @param string $ray Ray ID (16 hex characters).
	 */
	public static function event_url( string $ray ): string {
		$account = Connector::account_id();
		$zone    = (string) \Pixelated\OriginLock\Settings::get( 'cf_zone_name' );
		$ray     = strtolower( $ray );
		if ( '' === $account || '' === $zone || ! preg_match( '/^[a-f0-9]{16}$/', $ray ) ) {
			return self::url( self::SECURITY_EVENTS );
		}
		$url = 'https://dash.cloudflare.com/' . rawurlencode( $account ) . '/' . rawurlencode( $zone ) . '/security/analytics/events?ray-id=' . rawurlencode( $ray );
		/**
		 * Filters the direct link to one request in Cloudflare's Security Events.
		 *
		 * @param string $url Link.
		 * @param string $ray Ray ID.
		 */
		return (string) apply_filters( 'pxol_cloudflare_event_url', $url, $ray );
	}

	/**
	 * "Create token" link with the name and permissions filled in. Cloudflare's
	 * token page reads permissionGroupKeys (a JSON list of permission keys and
	 * read/edit) and name from the URL. The zone (Policies) is deliberately left
	 * for the person to set to this one domain.
	 *
	 * The key for Zone > Transform Rules is zone_transform_rules; plain
	 * transform_rules is the account-level permission, which cannot edit a
	 * zone's rules (confirmed in the dashboard). Zone > Zone Settings > Read
	 * (zone_settings) is optional: it lets the plugin read the SSL/TLS mode.
	 * Zone > Analytics > Read (analytics) is optional too: Cloudflare activity.
	 * So are Zone > Zone WAF > Read (zone_waf) and Zone > Security Center
	 * Insights > Read (zone_security_center_insights): the security checks.
	 *
	 * @param string $site Site hostname, used in the token name.
	 */
	public static function token_template( string $site ): string {
		$permissions = array(
			array(
				'key'  => 'zone',
				'type' => 'read',
			),
			array(
				'key'  => 'zone_transform_rules',
				'type' => 'edit',
			),
			array(
				'key'  => 'zone_settings',
				'type' => 'read',
			),
			array(
				'key'  => 'analytics',
				'type' => 'read',
			),
			array(
				'key'  => 'zone_waf',
				'type' => 'read',
			),
			array(
				'key'  => 'zone_security_center_insights',
				'type' => 'read',
			),
		);
		/**
		 * Filters the permissions pre-filled in the "Create token" link.
		 *
		 * @param array<int, array{key: string, type: string}> $permissions Permission keys.
		 */
		$permissions = (array) apply_filters( 'pxol_cloudflare_token_permissions', $permissions );
		$url         = self::token_url( $permissions, 'Origin Lock' . ( '' !== $site ? ' - ' . $site : '' ) );
		return (string) apply_filters( 'pxol_cloudflare_token_template_url', $url, $site );
	}

	/**
	 * "Create token" link for the temporary token that applies a fix. Zone
	 * and end date cannot be filled in from a link.
	 *
	 * @param string $site Site hostname, used in the token name.
	 */
	public static function fix_token( string $site ): string {
		return self::token_url(
			array(
				array(
					'key'  => 'zone_settings',
					'type' => 'edit',
				),
			),
			'Origin Lock, temporary - ' . $site
		);
	}

	/**
	 * Cloudflare's token form with permissions and a name filled in.
	 *
	 * @param array<int, array{key: string, type: string}> $permissions Permission keys.
	 * @param string                                       $name        Token name.
	 */
	private static function token_url( array $permissions, string $name ): string {
		return add_query_arg(
			array(
				'permissionGroupKeys' => rawurlencode( (string) wp_json_encode( $permissions ) ),
				'name'                => rawurlencode( $name ),
			),
			self::url( self::API_TOKENS )
		);
	}

	/**
	 * Label for a link button.
	 *
	 * @param string $key Link key.
	 */
	public static function label( string $key ): string {
		$labels = array(
			self::TRANSFORM_RULES => __( 'Open Transform Rules in Cloudflare®', 'pixelated-origin-lock' ),
			self::API_TOKENS      => __( 'Open API Tokens in Cloudflare®', 'pixelated-origin-lock' ),
			self::DNS             => __( 'Open DNS in Cloudflare®', 'pixelated-origin-lock' ),
			self::OVERVIEW        => __( 'Open the domain in Cloudflare®', 'pixelated-origin-lock' ),
			self::SSL_TLS         => __( 'Open SSL/TLS settings in Cloudflare®', 'pixelated-origin-lock' ),
			self::ORIGIN_CERTS    => __( 'Create an Origin Certificate in Cloudflare®', 'pixelated-origin-lock' ),
			self::SSL_TLS_CONFIG  => __( 'Open the SSL/TLS mode in Cloudflare®', 'pixelated-origin-lock' ),
			self::SECURITY_EVENTS => __( 'Open Security Events in Cloudflare®', 'pixelated-origin-lock' ),
			self::SECURITY        => __( 'Open Security in Cloudflare®', 'pixelated-origin-lock' ),
			self::SECURITY_RULES  => __( 'Open Security rules in Cloudflare®', 'pixelated-origin-lock' ),
			self::SECURITY_CONFIG => __( 'Open Security settings in Cloudflare®', 'pixelated-origin-lock' ),
			self::EDGE_CERTS      => __( 'Open Edge Certificates in Cloudflare®', 'pixelated-origin-lock' ),
		);
		return $labels[ $key ] ?? __( 'Open in Cloudflare®', 'pixelated-origin-lock' );
	}

	/**
	 * An external link that opens in a new tab.
	 *
	 * @param string $key   Link key.
	 * @param string $label Link text; defaults to label().
	 */
	public static function html( string $key, string $label = '' ): string {
		$url = self::url( $key );
		if ( '' === $url ) {
			return '';
		}
		return '<a class="pxol-cf-link" href="' . esc_url( $url ) . '" target="_blank" rel="noopener noreferrer">' . esc_html( '' !== $label ? $label : self::label( $key ) ) . ' <span class="dashicons dashicons-external" aria-hidden="true"></span><span class="screen-reader-text"> ' . esc_html__( '(opens in a new tab)', 'pixelated-origin-lock' ) . '</span></a>';
	}
}
