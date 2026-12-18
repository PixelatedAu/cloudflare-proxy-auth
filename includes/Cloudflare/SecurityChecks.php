<?php
/**
 * Cloudflare security checks: Security Insights, HTTPS settings and
 * WordPress-specific checks, in plain words.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock\Cloudflare;

use Pixelated\OriginLock\Errors\OriginLockException;
use Pixelated\OriginLock\Logger;
use Pixelated\OriginLock\Scheduler;
use Pixelated\OriginLock\Settings;
use Pixelated\OriginLock\Support\Store;

/**
 * Reads, once a day and on "Check now", what Cloudflare can tell about the
 * domain's security: its own Security Insights findings (Security Center
 * Insights Read), the HTTPS settings (Zone Settings Read) and whether custom
 * security rules cover WordPress's login (Zone WAF Read). Each is optional:
 * a missing permission shows as "Not checked". Read-only; rule expressions
 * are scanned for WordPress paths and never stored.
 */
final class SecurityChecks {

	public const STATE         = 'security_checks';
	public const HIDDEN_OPTION = 'pxol_hidden_checks';

	public const LOOK        = 'look';
	public const OPTIONAL    = 'optional';
	public const OK          = 'ok';
	public const NOT_CHECKED = 'not_checked';

	/**
	 * Insight classes the plugin's own checks already cover.
	 */
	private const COVERED = '/always_use_https|hsts|min_tls|ssl_mode|ssl_tls_mode/';

	/**
	 * Read everything now and remember it. Never throws.
	 *
	 * @return array<string, mixed>|null Result, or null when not connected.
	 */
	public static function refresh(): ?array {
		if ( ! Connector::connected() ) {
			return null;
		}
		$zone   = (string) Settings::get( 'cf_zone_id' );
		$result = array(
			'time'    => time(),
			'zone_id' => $zone,
		);
		try {
			$api = ApiClient::from_storage();

			$insights                 = $api->read_optional( "/zones/{$zone}/security-center/insights?dismissed=false&per_page=50" );
			$result['insights']       = '' === $insights['error'] ? self::insights( $insights['result'] ) : null;
			$result['insights_error'] = $insights['error'];
			$settings                 = $api->read_optional( "/zones/{$zone}/settings" );
			$result['settings']       = '' === $settings['error'] ? self::settings( $settings['result'] ) : null;
			$result['settings_error'] = $settings['error'];
			$rules                    = $api->read_optional( "/zones/{$zone}/rulesets/phases/http_request_firewall_custom/entrypoint" );
			$result['rules']          = in_array( $rules['error'], array( '', 'absent' ), true ) ? self::rules( $rules['result'] ) : null;
			$result['rules_error']    = 'absent' === $rules['error'] ? '' : $rules['error'];
		} catch ( OriginLockException $e ) {
			$result['error'] = $e->error_code();
		}
		Scheduler::set_state( self::STATE, $result );
		Logger::log(
			Logger::INFO,
			Logger::CH_CLOUDFLARE,
			'Checked Cloudflare\'s security settings.',
			array(
				'insights' => $result['insights_error'] ?? ( $result['error'] ?? '' ),
				'settings' => $result['settings_error'] ?? '',
				'rules'    => $result['rules_error'] ?? '',
			)
		);
		return $result;
	}

	/**
	 * Hourly task: refresh once a day.
	 */
	public static function scheduled_refresh(): void {
		$last = self::last();
		if ( ! $last || time() - (int) $last['time'] > DAY_IN_SECONDS - HOUR_IN_SECONDS ) {
			self::refresh();
		}
	}

	/**
	 * The last result for the connected domain, or null.
	 *
	 * @return array<string, mixed>|null
	 */
	public static function last(): ?array {
		$last = Scheduler::state( self::STATE );
		return is_array( $last ) && ( $last['zone_id'] ?? '' ) === (string) Settings::get( 'cf_zone_id' ) ? $last : null;
	}

	/**
	 * Forget the last result (with the token).
	 */
	public static function forget(): void {
		Scheduler::set_state( self::STATE, null );
	}

	/**
	 * The findings, without anything not needed to explain them.
	 *
	 * @param mixed $result API result.
	 * @return array<int, array{class: string, severity: string, text: string, detail: string}>
	 */
	private static function insights( $result ): array {
		$issues = is_array( $result ) && isset( $result['issues'] ) && is_array( $result['issues'] ) ? $result['issues'] : array();
		$out    = array();
		foreach ( array_slice( $issues, 0, 50 ) as $issue ) {
			if ( ! is_array( $issue ) || '' === (string) ( $issue['issue_class'] ?? '' ) ) {
				continue;
			}
			$out[] = array(
				'class'    => substr( sanitize_key( (string) $issue['issue_class'] ), 0, 80 ),
				'severity' => strtolower( substr( (string) ( $issue['severity'] ?? '' ), 0, 20 ) ),
				'text'     => substr( wp_strip_all_tags( (string) ( $issue['resolve_text'] ?? '' ) ), 0, 400 ),
				'detail'   => substr( wp_strip_all_tags( (string) ( $issue['payload']['offending_text'] ?? '' ) ), 0, 200 ),
			);
		}
		return $out;
	}

	/**
	 * The zone settings the checks use.
	 *
	 * @param mixed $result API result (list of id/value).
	 * @return array<string, mixed>
	 */
	private static function settings( $result ): array {
		$out = array();
		foreach ( is_array( $result ) ? $result : array() as $setting ) {
			$id = is_array( $setting ) ? (string) ( $setting['id'] ?? '' ) : '';
			if ( 'always_use_https' === $id || 'min_tls_version' === $id ) {
				$out[ $id ] = (string) $setting['value'];
			} elseif ( 'security_header' === $id ) {
				$hsts        = $setting['value']['strict_transport_security'] ?? null;
				$out['hsts'] = is_array( $hsts ) ? ( ! empty( $hsts['enabled'] ) ? 'on' : 'off' ) : '';
			}
		}
		return $out;
	}

	/**
	 * Which WordPress paths the enabled custom security rules mention.
	 * The expressions themselves are not kept.
	 *
	 * @param mixed $result Ruleset, or null when there is none.
	 * @return array{count: int, login: bool, xmlrpc: bool}
	 */
	private static function rules( $result ): array {
		$rules = is_array( $result ) && isset( $result['rules'] ) && is_array( $result['rules'] ) ? $result['rules'] : array();
		$rules = array_filter( $rules, static fn( $rule ) => is_array( $rule ) && ( $rule['enabled'] ?? true ) );
		$text  = strtolower( implode( "\n", array_map( static fn( $rule ) => (string) ( $rule['expression'] ?? '' ), $rules ) ) );
		return array(
			'count'  => count( $rules ),
			'login'  => str_contains( $text, 'wp-login' ),
			'xmlrpc' => str_contains( $text, 'xmlrpc' ),
		);
	}

	/**
	 * Every check, most important first.
	 *
	 * @param array<string, mixed>|null $data     Last result (defaults to last()).
	 * @param array<string, mixed>|null $activity Cloudflare activity snapshot (defaults to Activity::last()).
	 * @return array<int, array{id: string, status: string, title: string, meaning: string, link: string, page: string, hidden: bool}>
	 */
	public static function checks( ?array $data = null, ?array $activity = null ): array {
		$data     = $data ?? self::last();
		$activity = $activity ?? Activity::last();
		if ( ! $data || ! empty( $data['error'] ) ) {
			return array();
		}
		$checks = array();
		$add    = static function ( string $id, string $status, string $title, string $meaning, string $link = '', string $page = '' ) use ( &$checks ) {
			$checks[] = array(
				'id'      => $id,
				'status'  => $status,
				'title'   => $title,
				'meaning' => $meaning,
				'link'    => $link,
				'page'    => $page,
			);
		};

		// HTTPS settings.
		if ( is_array( $data['settings'] ?? null ) ) {
			$settings = $data['settings'];
			if ( in_array( $settings['always_use_https'] ?? '', array( 'on', 'off' ), true ) ) {
				$on = 'on' === $settings['always_use_https'];
				$add(
					'always-https',
					$on ? self::OK : self::LOOK,
					$on ? __( 'Always Use HTTPS is on', 'pixelated-origin-lock' ) : __( 'Always Use HTTPS is off', 'pixelated-origin-lock' ),
					$on ? __( 'Visitors who type http:// are sent to the secure https:// address.', 'pixelated-origin-lock' ) : __( 'Visitors who type http:// stay on an unencrypted page, where logins and forms can be read in transit. Turn it on in Cloudflare.', 'pixelated-origin-lock' ),
					DashboardLinks::EDGE_CERTS
				);
			}
			$tls = (string) ( $settings['min_tls_version'] ?? '' );
			if ( '' !== $tls ) {
				$old = in_array( $tls, array( '1.0', '1.1' ), true );
				$add(
					'min-tls',
					$old ? self::OPTIONAL : self::OK,
					/* translators: %s: TLS version, e.g. 1.2 */
					sprintf( __( 'Oldest TLS version allowed: %s', 'pixelated-origin-lock' ), $tls ),
					$old ? __( 'Browsers stopped using TLS 1.0 and 1.1 years ago, and they have known weaknesses. Raising the minimum to 1.2 does not affect real visitors.', 'pixelated-origin-lock' ) : __( 'Outdated, weaker versions of TLS are refused.', 'pixelated-origin-lock' ),
					DashboardLinks::EDGE_CERTS
				);
			}
			if ( in_array( $settings['hsts'] ?? '', array( 'on', 'off' ), true ) ) {
				$on = 'on' === $settings['hsts'];
				$add(
					'hsts',
					$on ? self::OK : self::OPTIONAL,
					$on ? __( 'HSTS is on', 'pixelated-origin-lock' ) : __( 'HSTS is off', 'pixelated-origin-lock' ),
					$on ? __( 'Browsers remember to use HTTPS for this site, even if a link says http://.', 'pixelated-origin-lock' ) : __( 'HSTS makes browsers always use HTTPS for this site. Turn it on only once HTTPS works everywhere, subdomains included: browsers remember it for months, so it is hard to undo.', 'pixelated-origin-lock' ),
					DashboardLinks::EDGE_CERTS
				);
			}
		}

		// WordPress: login protection and blocks that may have stopped editors.
		if ( is_array( $data['rules'] ?? null ) ) {
			$rules   = $data['rules'];
			$covered = ! empty( $rules['login'] );
			$add(
				'wp-login-rule',
				$covered ? self::OK : self::OPTIONAL,
				$covered ? __( 'A custom security rule covers the WordPress login page', 'pixelated-origin-lock' ) : __( 'No custom security rule protects the WordPress login page', 'pixelated-origin-lock' ),
				$covered
					? ( ! empty( $rules['xmlrpc'] ) ? __( 'Your custom rules mention wp-login.php and xmlrpc.php, the addresses password-guessing bots use.', 'pixelated-origin-lock' ) : __( 'Your custom rules mention wp-login.php. Bots also guess passwords through xmlrpc.php; add it to the rule unless you use the WordPress mobile app or Jetpack.', 'pixelated-origin-lock' ) )
					: __( 'Bots guess passwords through wp-login.php and xmlrpc.php. A custom rule can show them a Managed Challenge, which real people pass in a click. Leave xmlrpc.php out if you use the WordPress mobile app or Jetpack. Not needed if a security plugin already limits logins.', 'pixelated-origin-lock' ),
				DashboardLinks::SECURITY_RULES
			);
		}
		if ( is_array( $activity['events'] ?? null ) ) {
			$editor = array_filter(
				$activity['events'],
				static fn( $e ) => Activity::stopped( (string) $e['action'] ) && in_array( BlockExplainer::part( (string) $e['path'] ), array( 'admin', 'uploads' ), true )
			);
			$add(
				'editor-blocks',
				$editor ? self::LOOK : self::OK,
				$editor ? __( 'Cloudflare blocked requests to the WordPress admin or media uploads', 'pixelated-origin-lock' ) : __( 'No blocks on the WordPress admin or media uploads', 'pixelated-origin-lock' ),
				$editor ? __( 'Blocks there are often mistakes that stop you or your editors, for example when uploading an image. Check them on Cloudflare activity and look up their Ray IDs.', 'pixelated-origin-lock' ) : __( 'In the last 7 days of Cloudflare\'s security log, nothing in the WordPress admin or media uploads was blocked.', 'pixelated-origin-lock' ),
				'',
				'activity'
			);
		}

		// Cloudflare's own findings.
		foreach ( is_array( $data['insights'] ?? null ) ? $data['insights'] : array() as $insight ) {
			if ( preg_match( self::COVERED, $insight['class'] ) ) {
				continue;
			}
			$copy = self::insight_copy( $insight );
			$add( 'cf-' . $insight['class'], $copy['status'], $copy['title'], $copy['meaning'], $copy['link'] );
		}

		// What could not be checked.
		$missing = array(
			'settings' => array( __( 'HTTPS settings', 'pixelated-origin-lock' ), 'Zone Settings' ),
			'rules'    => array( __( 'Login protection rules', 'pixelated-origin-lock' ), 'Zone WAF' ),
			'insights' => array( __( 'Cloudflare\'s security findings (Security Insights)', 'pixelated-origin-lock' ), 'Security Center Insights' ),
		);
		foreach ( $missing as $area => $text ) {
			$error = (string) ( $data[ $area . '_error' ] ?? '' );
			if ( '' === $error ) {
				continue;
			}
			$add(
				'not-checked-' . $area,
				self::NOT_CHECKED,
				/* translators: %s: what was not checked */
				sprintf( __( 'Not checked: %s', 'pixelated-origin-lock' ), $text[0] ),
				'no_permission' === $error
					/* translators: %s: Cloudflare permission name, e.g. "Zone WAF" */
					? sprintf( __( 'The API token is not allowed to read this. Blocking is not affected. To include it, edit the token in Cloudflare and add the permission Zone > %s > Read.', 'pixelated-origin-lock' ), $text[1] )
					: __( 'Cloudflare could not be asked. The plugin tries again tomorrow, or choose "Check now".', 'pixelated-origin-lock' ),
				'no_permission' === $error ? DashboardLinks::API_TOKENS : ''
			);
		}

		$hidden = self::hidden_ids();
		$order  = array_flip( array( self::LOOK, self::OPTIONAL, self::NOT_CHECKED, self::OK ) );
		foreach ( $checks as &$check ) {
			$check['hidden'] = self::OK !== $check['status'] && in_array( $check['id'], $hidden, true );
		}
		unset( $check );
		usort( $checks, static fn( $a, $b ) => $order[ $a['status'] ] <=> $order[ $b['status'] ] );
		return $checks;
	}

	/**
	 * Our words for a Security Insights finding; Cloudflare's own text for
	 * findings the plugin does not know.
	 *
	 * @param array{class: string, severity: string, text: string, detail: string} $insight Finding.
	 * @return array{status: string, title: string, meaning: string, link: string}
	 */
	private static function insight_copy( array $insight ): array {
		switch ( $insight['class'] ) {
			case 'manage_bot_fight_mode':
				return array(
					'status'  => self::OPTIONAL,
					'title'   => __( 'Bot Fight Mode is off', 'pixelated-origin-lock' ),
					'meaning' => __( 'Bot Fight Mode challenges known bots for free. It cannot be turned off for single addresses, so it can also block services a WordPress site relies on, such as uptime monitors, payment webhooks and Jetpack. Turn it on only if you can live with that.', 'pixelated-origin-lock' ),
					'link'    => DashboardLinks::SECURITY_CONFIG,
				);
			case 'security_txt_not_enabled':
				return array(
					'status'  => self::OPTIONAL,
					'title'   => __( 'No security.txt file', 'pixelated-origin-lock' ),
					'meaning' => __( 'A security.txt file tells researchers how to report a security problem with your site. Cloudflare can serve one for you.', 'pixelated-origin-lock' ),
					'link'    => DashboardLinks::SECURITY_CONFIG,
				);
			case 'spf_record_missing':
				return array(
					'status'  => self::LOOK,
					'title'   => __( 'No SPF email record', 'pixelated-origin-lock' ),
					'meaning' => __( 'Without SPF, anyone can send email that claims to come from your domain, and WordPress\'s own emails are more likely to land in spam. If the domain sends no email at all, publish "v=spf1 -all".', 'pixelated-origin-lock' ),
					'link'    => DashboardLinks::DNS,
				);
			case 'spf_record_too_many_lookups':
				return array(
					'status'  => self::LOOK,
					'title'   => __( 'Your SPF email record needs too many lookups', 'pixelated-origin-lock' ),
					'meaning' => __( 'Mail servers stop after 10 DNS lookups, so checks on email from your domain fail and it may land in spam. Remove services you no longer send email through from the record.', 'pixelated-origin-lock' ) . ( '' !== $insight['detail'] ? ' ' . sprintf( /* translators: %s: part of the record */ __( 'Cloudflare points at: %s', 'pixelated-origin-lock' ), $insight['detail'] ) : '' ),
					'link'    => DashboardLinks::DNS,
				);
			case 'dmarc_record_missing':
				return array(
					'status'  => self::LOOK,
					'title'   => __( 'No DMARC email record', 'pixelated-origin-lock' ),
					'meaning' => __( 'DMARC tells mail servers what to do with email that claims to come from your domain but fails its checks, which makes your domain harder to use for phishing.', 'pixelated-origin-lock' ),
					'link'    => DashboardLinks::DNS,
				);
		}
		$text = trim( (string) preg_replace( '/\s+/', ' ', $insight['text'] ) );
		if ( preg_match( '/^.{1,240}?[.!?](\s|$)/', $text, $m ) ) {
			$text = trim( $m[0] );
		}
		$title = ucfirst( str_replace( '_', ' ', $insight['class'] ) );
		return array(
			'status'  => 'low' === $insight['severity'] ? self::OPTIONAL : self::LOOK,
			'title'   => $title,
			'meaning' => '' !== $text ? $text : __( 'Cloudflare suggests a change. Open Security in Cloudflare for the details.', 'pixelated-origin-lock' ),
			'link'    => DashboardLinks::SECURITY,
		);
	}

	/**
	 * How many checks need a look and are not hidden.
	 */
	public static function attention(): int {
		return count( array_filter( self::checks(), static fn( $c ) => self::LOOK === $c['status'] && ! $c['hidden'] ) );
	}

	/**
	 * Ids of hidden checks.
	 *
	 * @return string[]
	 */
	public static function hidden_ids(): array {
		$ids = Store::get( self::HIDDEN_OPTION, array() );
		return is_array( $ids ) ? array_values( array_filter( $ids, 'is_string' ) ) : array();
	}

	/**
	 * Hide or show a check.
	 *
	 * @param string $id   Check id.
	 * @param bool   $hide Hide (true) or show again.
	 */
	public static function set_hidden( string $id, bool $hide ): void {
		$id  = sanitize_key( $id );
		$ids = array_values( array_diff( self::hidden_ids(), array( $id ) ) );
		if ( $hide && '' !== $id ) {
			$ids[] = $id;
		}
		Store::set( self::HIDDEN_OPTION, array_slice( $ids, -100 ) );
	}

	/**
	 * Label of a status.
	 *
	 * @param string $status Status.
	 */
	public static function status_label( string $status ): string {
		$labels = array(
			self::LOOK        => __( 'Needs a look', 'pixelated-origin-lock' ),
			self::OPTIONAL    => __( 'Optional', 'pixelated-origin-lock' ),
			self::OK          => __( 'OK', 'pixelated-origin-lock' ),
			self::NOT_CHECKED => __( 'Not checked', 'pixelated-origin-lock' ),
		);
		return $labels[ $status ] ?? $status;
	}
}
