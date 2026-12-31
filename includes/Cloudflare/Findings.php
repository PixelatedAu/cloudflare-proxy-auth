<?php
/**
 * Wording for the findings of Cloudflare Security Insights.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock\Cloudflare;

use Pixelated\OriginLock\Settings;

/**
 * What a finding is called, what it means and where it is fixed. Which
 * findings are shown, and with what else, is up to SecurityChecks.
 */
final class Findings {

	/**
	 * Findings whose fix may need a paid plan.
	 */
	private const PAID = '/managed_rule|(^|_)waf(_|$)|super_bot|api_shield|schema_validation/';

	/**
	 * Whether the fix may need a paid Cloudflare plan. Ours to know: the API
	 * has no prices or plans.
	 *
	 * @param string $issue_class Issue class.
	 */
	public static function may_cost( string $issue_class ): bool {
		return 1 === preg_match( self::PAID, $issue_class );
	}

	/**
	 * Our words for a Security Insights finding. Known findings, and families
	 * of findings recognised by their class name, get plain wording and the
	 * Cloudflare page where they are fixed; anything else gets Cloudflare's
	 * own text. Cloudflare's own fix link is used when it sent one.
	 *
	 * @param array<string, string> $insight Finding (class, severity, text, detail, subject, link).
	 * @return array{status: string, title: string, meaning: string, link: string, url: string, url_label: string}
	 */
	public static function copy( array $insight ): array {
		$issue_class = $insight['class'];
		$copy        = self::known( $issue_class, (string) ( $insight['detail'] ?? '' ) );
		if ( ! $copy ) {
			$text = trim( (string) preg_replace( '/\s+/', ' ', (string) ( $insight['text'] ?? '' ) ) );
			if ( preg_match( '/^.{1,240}?[.!?](\s|$)/', $text, $m ) ) {
				$text = trim( $m[0] );
			}
			// A rating alone does not make a finding we know nothing about urgent.
			$statuses = array(
				'critical' => SecurityChecks::LOOK,
				'low'      => SecurityChecks::OPTIONAL,
			);
			$copy     = array(
				'status'  => $statuses[ $insight['severity'] ] ?? SecurityChecks::SUGGESTED,
				'title'   => self::class_title( $issue_class ),
				'meaning' => '' !== $text ? $text : __( 'The Cloudflare® Security Insights lists this as something to review. Its page in Cloudflare® explains the risk and the recommended fix.', 'pixelated-origin-lock' ),
				'link'    => self::fix_page( $issue_class ),
			);
		}
		$subject = (string) ( $insight['subject'] ?? '' );
		if ( '' !== $subject && ! in_array( $subject, array( (string) Settings::get( 'cf_zone_name' ), (string) Settings::get( 'cf_zone_id' ) ), true ) ) {
			/* translators: %s: hostname or item Cloudflare found the problem on */
			$copy['meaning'] .= ' ' . sprintf( __( 'Found on: %s.', 'pixelated-origin-lock' ), $subject );
		}
		// Always a way to Cloudflare's own explanation: its fix link, or Security Insights.
		$own               = (string) ( $insight['link'] ?? '' );
		$copy['url']       = '' !== $own ? $own : SecurityChecks::INSIGHTS_URL;
		$copy['url_label'] = '' !== $own ? __( 'See the Cloudflare® recommendation', 'pixelated-origin-lock' ) : __( 'Open Security Insights in Cloudflare®', 'pixelated-origin-lock' );
		return $copy;
	}

	/**
	 * Wording for findings the plugin knows, or null.
	 *
	 * @param string $issue_class Issue class.
	 * @param string $detail Part of a record Cloudflare points at.
	 * @return array{status: string, title: string, meaning: string, link: string}|null
	 */
	private static function known( string $issue_class, string $detail ): ?array {
		$copy = static fn( string $status, string $title, string $meaning, string $link ) => array(
			'status'  => $status,
			'title'   => $title,
			'meaning' => $meaning,
			'link'    => $link,
		);
		switch ( $issue_class ) {
			case 'manage_bot_fight_mode':
				return $copy( SecurityChecks::OPTIONAL, __( 'Bot Fight Mode is off', 'pixelated-origin-lock' ), __( 'Bot Fight Mode challenges known bots for free. It cannot be turned off for single paths, so it can also block services a WordPress site relies on, such as uptime monitors, payment webhooks and Jetpack. Turn it on only if you can live with that.', 'pixelated-origin-lock' ), DashboardLinks::SECURITY_CONFIG );
			case 'security_txt_not_enabled':
				return $copy( SecurityChecks::OPTIONAL, __( 'No security.txt file', 'pixelated-origin-lock' ), __( 'A security.txt file tells researchers how to report a security problem with your site. Cloudflare® can serve one for you.', 'pixelated-origin-lock' ), DashboardLinks::SECURITY_CONFIG );
			case 'spf_record_missing':
				return $copy( SecurityChecks::LOOK, __( 'No SPF email record', 'pixelated-origin-lock' ), __( 'Without SPF, anyone can send email that claims to come from your domain, and WordPress\'s own emails are more likely to land in spam. If the domain sends no email at all, publish "v=spf1 -all".', 'pixelated-origin-lock' ), DashboardLinks::DNS );
			case 'spf_record_too_many_lookups':
				return $copy(
					SecurityChecks::LOOK,
					__( 'Your SPF email record needs too many lookups', 'pixelated-origin-lock' ),
					__( 'Mail servers stop after 10 DNS lookups, so checks on email from your domain fail and it may land in spam. Remove services you no longer send email through from the record.', 'pixelated-origin-lock' ) . ( '' !== $detail ? ' ' . sprintf( /* translators: %s: part of the record */ __( 'Cloudflare® points at: %s', 'pixelated-origin-lock' ), $detail ) : '' ),
					DashboardLinks::DNS
				);
			case 'dmarc_record_missing':
				return $copy( SecurityChecks::LOOK, __( 'No DMARC email record', 'pixelated-origin-lock' ), __( 'DMARC tells mail servers what to do with email that claims to come from your domain but fails its checks, which makes your domain harder to use for phishing.', 'pixelated-origin-lock' ), DashboardLinks::DNS );
			case 'tls_ecdsa_p256':
				return $copy( SecurityChecks::OPTIONAL, __( 'About the certificate Cloudflare® shows visitors (ECDSA P-256)', 'pixelated-origin-lock' ), __( 'Cloudflare® flags the type of key on the certificate it shows visitors for this domain: ECDSA with the P-256 curve. Cloudflare® renews the certificates it manages (Universal and Advanced) itself; if you uploaded your own certificate, check it under Edge Certificates. The Cloudflare® recommendation says whether anything needs doing.', 'pixelated-origin-lock' ), DashboardLinks::EDGE_CERTS );
		}
		$families = array(
			'/tls_version|min_tls|tls_1_[01]/' => array( SecurityChecks::OPTIONAL, __( 'Old TLS versions are allowed', 'pixelated-origin-lock' ), __( 'Some hostnames on this domain accept TLS 1.0 or 1.1, which browsers stopped using years ago and which have known weaknesses. Set Minimum TLS Version to TLS 1.2 under Edge Certificates; real visitors are not affected.', 'pixelated-origin-lock' ), DashboardLinks::EDGE_CERTS ),
			'/always_use_https/'               => array( SecurityChecks::LOOK, __( 'Always Use HTTPS is off', 'pixelated-origin-lock' ), __( 'Visitors who type http:// stay on an unencrypted page, where logins and forms can be read in transit. Turn on Always Use HTTPS under Edge Certificates.', 'pixelated-origin-lock' ), DashboardLinks::EDGE_CERTS ),
			'/hsts/'                           => array( SecurityChecks::OPTIONAL, __( 'HSTS is off', 'pixelated-origin-lock' ), __( 'HSTS makes browsers always use HTTPS for this site. Turn it on only once HTTPS works everywhere, subdomains included: browsers remember it for months, so it is hard to undo.', 'pixelated-origin-lock' ), DashboardLinks::EDGE_CERTS ),
			'/unproxied|proxy/'                => array( SecurityChecks::LOOK, __( 'A DNS record bypasses Cloudflare®', 'pixelated-origin-lock' ), __( 'A DNS record is set to "DNS only" (grey cloud), so its IP address is public and requests to it bypass Cloudflare®. If it points at this server, anyone can find the server\'s IP address. Turn on the proxy (orange cloud) for it in DNS, or remove it if it is not needed.', 'pixelated-origin-lock' ), DashboardLinks::DNS ),
			'/dangling/'                       => array( SecurityChecks::LOOK, __( 'A DNS record points at something that no longer exists', 'pixelated-origin-lock' ), __( 'Someone else could claim what it points at and serve their own content on your subdomain. Remove the record in DNS if you no longer use it.', 'pixelated-origin-lock' ), DashboardLinks::DNS ),
			'/spf/'                            => array( SecurityChecks::LOOK, __( 'Your SPF email record needs attention', 'pixelated-origin-lock' ), __( 'SPF lists the servers allowed to send email for your domain. A problem with it lets others send email in your name and makes your own email more likely to land in spam.', 'pixelated-origin-lock' ), DashboardLinks::DNS ),
			'/dmarc/'                          => array( SecurityChecks::LOOK, __( 'Your DMARC email record needs attention', 'pixelated-origin-lock' ), __( 'DMARC tells mail servers what to do with email that claims to come from your domain but fails its checks. As it is, spoofed email is not blocked.', 'pixelated-origin-lock' ), DashboardLinks::DNS ),
			'/mfa|two_factor|2fa/'             => array( SecurityChecks::LOOK, __( 'A Cloudflare® account member does not use two-factor login', 'pixelated-origin-lock' ), __( 'Anyone who learns their password can change your Cloudflare® settings, including turning off this protection. Ask them to turn on two-factor authentication in their Cloudflare® profile.', 'pixelated-origin-lock' ), '' ),
			'/managed_rule|waf/'               => array( SecurityChecks::OPTIONAL, __( 'The Cloudflare® managed rules are not in use', 'pixelated-origin-lock' ), __( 'The Cloudflare® managed rules block known attacks on WordPress and its plugins. The full set comes with paid plans; a smaller set is on every plan.', 'pixelated-origin-lock' ), DashboardLinks::SECURITY_RULES ),
			'/bot/'                            => array( SecurityChecks::OPTIONAL, __( 'A bot protection setting is off', 'pixelated-origin-lock' ), __( 'Cloudflare® suggests a change to how it handles bots. Bot protection can also block services a WordPress site relies on, such as uptime monitors, payment webhooks and Jetpack, so test after turning it on.', 'pixelated-origin-lock' ), DashboardLinks::SECURITY_CONFIG ),
		);
		foreach ( $families as $pattern => $entry ) {
			if ( preg_match( $pattern, $issue_class ) ) {
				return $copy( ...$entry );
			}
		}
		return null;
	}

	/**
	 * The Cloudflare page for a finding the plugin has no words for, from
	 * its class name; '' for Security Insights itself.
	 *
	 * @param string $issue_class Issue class.
	 */
	private static function fix_page( string $issue_class ): string {
		$pages = array(
			'/dns|record|cname|_mx|dkim/'        => DashboardLinks::DNS,
			'/tls|ssl|cert|https/'               => DashboardLinks::EDGE_CERTS,
			'/rule|skip|ddos|leaked|rate_limit/' => DashboardLinks::SECURITY_RULES,
		);
		foreach ( $pages as $pattern => $link ) {
			if ( preg_match( $pattern, $issue_class ) ) {
				return $link;
			}
		}
		return '';
	}

	/**
	 * A readable title from a class name: tls_ecdsa_p256 => "TLS ECDSA P-256".
	 *
	 * @param string $issue_class Issue class.
	 */
	public static function class_title( string $issue_class ): string {
		$upper = array( 'tls', 'ssl', 'dns', 'spf', 'dmarc', 'dkim', 'hsts', 'ecdsa', 'rsa', 'api', 'mfa', 'waf', 'ip', 'ddos', 'cname', 'mx', 'casb', 'rdp', 'txt', 'ai' );
		$words = array_map(
			static function ( string $word ) use ( $upper ): string {
				if ( in_array( $word, $upper, true ) ) {
					return strtoupper( $word );
				}
				return preg_match( '/^p(\d{3})$/', $word, $m ) ? 'P-' . $m[1] : $word;
			},
			explode( '_', $issue_class )
		);
		return ucfirst( implode( ' ', $words ) );
	}
}
