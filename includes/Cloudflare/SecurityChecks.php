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
	public const SUGGESTED   = 'suggested';
	public const OK          = 'ok';
	public const NOT_CHECKED = 'not_checked';

	/**
	 * Insight classes the plugin's own checks already cover (pattern =>
	 * check id): skipped when that check is shown, to avoid doubles.
	 */
	private const COVERED = array(
		'/always_use_https/'               => 'always-https',
		'/hsts/'                           => 'hsts',
		'/min_tls|tls_version|tls_1_[01]/' => 'min-tls',
		'/security_txt/'                   => 'security-txt',
	);

	/**
	 * Insight classes left out: about speed, not security, and billed as an
	 * extra. The API cannot filter these: it has no such type and no prices.
	 */
	private const NOT_SECURITY = '/(^|_)argo(_|$)|smart_routing/';

	/**
	 * Cloudflare's Security Insights page (account level: the zone's own
	 * Security pages do not list the findings).
	 */
	public const INSIGHTS_URL = 'https://dash.cloudflare.com/?to=/:account/security-center';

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
			$file                     = $api->read_optional( "/zones/{$zone}/security-center/securitytxt" );
			if ( in_array( $file['error'], array( '', 'absent' ), true ) ) {
				// Only what the check needs, not the contact details.
				$file                   = SecurityTxt::normalise( $file['result'] );
				$result['security_txt'] = array(
					'on'      => $file && $file['enabled'],
					'expires' => $file ? $file['expires'] : '',
				);
			}
			$rules                 = $api->read_optional( "/zones/{$zone}/rulesets/phases/http_request_firewall_custom/entrypoint" );
			$result['rules']       = in_array( $rules['error'], array( '', 'absent' ), true ) ? self::rules( $rules['result'] ) : null;
			$result['rules_error'] = 'absent' === $rules['error'] ? '' : $rules['error'];
		} catch ( OriginLockException $e ) {
			$result['error'] = $e->error_code();
		}
		Scheduler::set_state( self::STATE, $result );
		Logger::log(
			Logger::INFO,
			Logger::CH_CLOUDFLARE,
			'Checked the Cloudflare® security settings.',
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
				'subject'  => substr( wp_strip_all_tags( (string) ( $issue['subject'] ?? '' ) ), 0, 120 ),
				'link'     => self::resolve_link( (string) ( $issue['resolve_link'] ?? '' ) ),
			);
		}
		return $out;
	}

	/**
	 * Cloudflare's link to the fix, kept only when it points into
	 * Cloudflare's dashboard or documentation.
	 *
	 * @param string $link resolve_link from the finding.
	 */
	public static function resolve_link( string $link ): string {
		$link = trim( $link );
		if ( str_starts_with( $link, '/?to=' ) || ( str_starts_with( $link, '/' ) && preg_match( '#:(account|zone)\b#', $link ) ) ) {
			$link = 'https://dash.cloudflare.com' . ( str_starts_with( $link, '/?to=' ) ? '' : '/?to=' ) . $link;
		}
		$parts = wp_parse_url( $link );
		if ( ! is_array( $parts ) || 'https' !== ( $parts['scheme'] ?? '' ) || ! in_array( $parts['host'] ?? '', array( 'dash.cloudflare.com', 'developers.cloudflare.com' ), true ) ) {
			return '';
		}
		return substr( esc_url_raw( $link ), 0, 400 );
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
	 * link is the DashboardLinks key of the page where it is fixed; url
	 * (with url_label) links Cloudflare's own finding: its fix link, or
	 * Security Insights; page is a plugin page: "activity" or "permissions".
	 *
	 * @return array<int, array{id: string, status: string, title: string, meaning: string, link: string, url: string, url_label: string, page: string, guide: string, fix: string, may_cost: bool, hidden: bool}>
	 */
	public static function checks( ?array $data = null, ?array $activity = null ): array {
		$data     = $data ?? self::last();
		$activity = $activity ?? Activity::last();
		if ( ! $data || ! empty( $data['error'] ) ) {
			return array();
		}
		$checks = array();
		$add    = static function ( string $id, string $status, string $title, string $meaning, string $link = '', string $page = '', string $url = '', string $url_label = '' ) use ( &$checks ) {
			$checks[] = array(
				'id'        => $id,
				'status'    => $status,
				'title'     => $title,
				'meaning'   => $meaning,
				'link'      => $link,
				'url'       => $url,
				'url_label' => $url_label,
				'page'      => $page,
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
					$on ? __( 'Visitors who type http:// are sent to the secure https:// address.', 'pixelated-origin-lock' ) : __( 'Visitors who type http:// stay on an unencrypted page, where logins and forms can be read in transit. Turn it on in Cloudflare®.', 'pixelated-origin-lock' ),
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

		if ( is_array( $data['security_txt'] ?? null ) ) {
			$copy = SecurityTxt::check( $data['security_txt'] );
			$add( 'security-txt', $copy['status'], $copy['title'], $copy['meaning'], DashboardLinks::SECURITY_CONFIG );
		}

		// WordPress: login protection and blocks that may have stopped editors.
		if ( is_array( $data['rules'] ?? null ) ) {
			$rules   = $data['rules'];
			$covered = ! empty( $rules['login'] );
			$add(
				'wp-login-rule',
				$covered ? self::OK : self::OPTIONAL,
				$covered ? __( 'A custom rule protects the WordPress login page', 'pixelated-origin-lock' ) : __( 'No custom rule protects the WordPress login page', 'pixelated-origin-lock' ),
				$covered
					? ( ! empty( $rules['xmlrpc'] ) ? __( 'Your custom rules mention wp-login.php and xmlrpc.php, the paths password-guessing bots use.', 'pixelated-origin-lock' ) : __( 'Your custom rules mention wp-login.php. Bots also guess passwords through xmlrpc.php; add it to the rule unless you use the WordPress mobile app or Jetpack.', 'pixelated-origin-lock' ) )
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
				$editor ? __( 'Cloudflare® blocked requests to the WordPress admin or media uploads', 'pixelated-origin-lock' ) : __( 'No blocks on the WordPress admin or media uploads', 'pixelated-origin-lock' ),
				$editor ? __( 'Blocks there are often mistakes that stop you or your editors, for example when uploading an image. Check them under Origin Lock > Activity and look up their Ray ID™ values.', 'pixelated-origin-lock' ) : __( 'In the last 7 days of Cloudflare® Security Events, nothing in the WordPress admin or media uploads was blocked.', 'pixelated-origin-lock' ),
				'',
				'activity'
			);
		}

		// Cloudflare's own findings.
		$ids  = array_column( $checks, 'id' );
		$seen = array();
		foreach ( is_array( $data['insights'] ?? null ) ? $data['insights'] : array() as $insight ) {
			if ( preg_match( self::NOT_SECURITY, $insight['class'] ) ) {
				continue;
			}
			foreach ( self::COVERED as $pattern => $check_id ) {
				if ( preg_match( $pattern, $insight['class'] ) && in_array( $check_id, $ids, true ) ) {
					continue 2;
				}
			}
			if ( isset( $seen[ $insight['class'] ] ) ) {
				continue; // The same finding for several hostnames: once is enough.
			}
			$seen[ $insight['class'] ] = true;
			$copy                      = Findings::copy( $insight );
			$fixed                     = Fixes::waiting( self::fix_id( $insight['class'] ) );
			if ( $fixed ) {
				$copy['status'] = self::OK;
				/* translators: %s: date */
				$copy['meaning'] = sprintf( __( 'Fixed with Origin Lock on %s. Cloudflare® lists its finding until it checks the domain again, which can take a week.', 'pixelated-origin-lock' ), wp_date( (string) get_option( 'date_format' ), $fixed ) );
			}
			$add( 'cf-' . $insight['class'], $copy['status'], $copy['title'], $copy['meaning'], $copy['link'], '', $copy['url'], $copy['url_label'] );
		}

		// What could not be checked.
		$missing = array(
			'settings' => array( __( 'HTTPS settings', 'pixelated-origin-lock' ), 'zone_settings' ),
			'rules'    => array( __( 'Custom rule for the login page', 'pixelated-origin-lock' ), 'zone_waf' ),
			'insights' => array( __( 'The Cloudflare® security findings (Security Insights)', 'pixelated-origin-lock' ), 'zone_security_center_insights' ),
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
					/* translators: %s: Cloudflare permission name, e.g. "App Security > Zone WAF > Read" */
					? sprintf( __( 'The API token does not have the %s permission. Blocking is not affected.', 'pixelated-origin-lock' ), TokenPermissions::name( $text[1] ) )
					: __( 'Cloudflare® could not be asked. The plugin tries again tomorrow, or choose "Check now".', 'pixelated-origin-lock' ),
				'',
				'no_permission' === $error ? 'permissions' : ''
			);
		}

		$hidden = self::hidden_ids();
		$order  = array_flip( array( self::LOOK, self::SUGGESTED, self::OPTIONAL, self::NOT_CHECKED, self::OK ) );
		foreach ( $checks as &$check ) {
			$insight           = str_starts_with( $check['id'], 'cf-' ) ? substr( $check['id'], 3 ) : '';
			$check['guide']    = FindingGuide::key( $check['id'] );
			$check['fix']      = '' !== $insight ? self::fix_id( $insight ) : ( Fixes::supports( $check['id'] ) ? $check['id'] : '' );
			$check['may_cost'] = '' !== $insight && Findings::may_cost( $insight );
			$check['hidden']   = self::OK !== $check['status'] && in_array( $check['id'], $hidden, true );
		}
		unset( $check );
		usort( $checks, static fn( $a, $b ) => $order[ $a['status'] ] <=> $order[ $b['status'] ] );
		return $checks;
	}

	/**
	 * The fix the plugin offers for a finding, or ''.
	 *
	 * @param string $issue_class Issue class.
	 */
	public static function fix_id( string $issue_class ): string {
		foreach ( self::COVERED as $pattern => $check_id ) {
			if ( preg_match( $pattern, $issue_class ) ) {
				return Fixes::supports( $check_id ) ? $check_id : '';
			}
		}
		return '';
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
			self::SUGGESTED   => __( 'Cloudflare® suggests', 'pixelated-origin-lock' ),
			self::OPTIONAL    => __( 'Optional', 'pixelated-origin-lock' ),
			self::OK          => __( 'OK', 'pixelated-origin-lock' ),
			self::NOT_CHECKED => __( 'Not checked', 'pixelated-origin-lock' ),
		);
		return $labels[ $status ] ?? $status;
	}
}
