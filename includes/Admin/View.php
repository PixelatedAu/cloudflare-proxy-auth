<?php
/**
 * Shared rendering helpers.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock\Admin;

use Pixelated\OriginLock\Access;
use Pixelated\OriginLock\AutoUpdates;
use Pixelated\OriginLock\Cloudflare\Activity;
use Pixelated\OriginLock\Cloudflare\ApiClient;
use Pixelated\OriginLock\Cloudflare\BlockExplainer;
use Pixelated\OriginLock\Cloudflare\Connector;
use Pixelated\OriginLock\Cloudflare\DashboardLinks;
use Pixelated\OriginLock\Cloudflare\EventFilter;
use Pixelated\OriginLock\Cloudflare\Detector;
use Pixelated\OriginLock\Cloudflare\IpRanges;
use Pixelated\OriginLock\Cloudflare\OriginCertificate;
use Pixelated\OriginLock\Cloudflare\FindingGuide;
use Pixelated\OriginLock\Cloudflare\Fixes;
use Pixelated\OriginLock\Cloudflare\SecurityChecks;
use Pixelated\OriginLock\Cloudflare\SslMode;
use Pixelated\OriginLock\Cloudflare\TokenPermissions;
use Pixelated\OriginLock\Cloudflare\UserAgent;
use Pixelated\OriginLock\Cloudflare\TransformRule;
use Pixelated\OriginLock\Changelog;
use Pixelated\OriginLock\Errors\ErrorCatalog;
use Pixelated\OriginLock\Errors\OriginLockException;
use Pixelated\OriginLock\HtaccessDebug;
use Pixelated\OriginLock\KeyManager;
use Pixelated\OriginLock\Notices;
use Pixelated\OriginLock\Scheduler;
use Pixelated\OriginLock\Settings;

/**
 * Small, reusable pieces of the admin UI. Everything is escaped here.
 */
final class View {

	/**
	 * Tags allowed in text that carries Cloudflare dashboard links.
	 */
	private const LINK_TAGS = array(
		'a'    => array(
			'class'  => true,
			'href'   => true,
			'target' => true,
			'rel'    => true,
		),
		'span' => array(
			'class'       => true,
			'aria-hidden' => true,
		),
	);

	/**
	 * Messages from the last action.
	 */
	public static function flash_messages(): void {
		foreach ( Notices::take_flash() as $flash ) {
			if ( 'error' === $flash['type'] ) {
				self::error_entry( ErrorCatalog::get( $flash['message'], $flash['context'] ) );
				continue;
			}
			printf(
				'<div class="notice notice-%s is-dismissible"><p>%s</p></div>',
				esc_attr( in_array( $flash['type'], array( 'success', 'warning', 'info' ), true ) ? $flash['type'] : 'info' ),
				esc_html( $flash['message'] )
			);
		}
	}

	/**
	 * A catalogue entry: title, explanation and fix steps.
	 *
	 * @param array<string, mixed> $entry        Catalogue entry.
	 * @param string               $dismiss_code Code to offer a dismiss button for.
	 */
	public static function error_entry( array $entry, string $dismiss_code = '' ): void {
		$class = array(
			'critical' => 'error',
			'error'    => 'error',
			'warning'  => 'warning',
			'info'     => 'info',
		);
		echo '<div class="notice notice-' . esc_attr( $class[ $entry['severity'] ] ?? 'error' ) . ' inline pxol-problem">';
		echo '<p><strong>' . esc_html( $entry['title'] ) . '</strong></p>';
		echo '<p>' . esc_html( $entry['explanation'] ) . '</p>';
		if ( ! empty( $entry['fix'] ) ) {
			echo '<p class="pxol-fix-heading">' . esc_html__( 'How to fix it:', 'pixelated-origin-lock' ) . '</p><ol class="pxol-fix">';
			foreach ( $entry['fix'] as $step ) {
				echo '<li>' . self::place_links( esc_html( $step ) ) . '</li>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Escaped, then links added.
			}
			echo '</ol>';
		}
		if ( 'permissions' === ( $entry['link'] ?? '' ) ) {
			echo '<p>' . TokenPermissions::link() . '</p>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Built from escaped parts.
		} elseif ( ! empty( $entry['link'] ) ) {
			echo '<p>' . DashboardLinks::html( (string) $entry['link'] ) . '</p>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Built from escaped parts.
		}
		if ( ! empty( $entry['technical'] ) ) {
			echo '<details class="pxol-technical"><summary>' . esc_html__( 'Technical details', 'pixelated-origin-lock' ) . '</summary><table class="widefat striped"><tbody>';
			foreach ( $entry['technical'] as $label => $value ) {
				echo '<tr><th>' . esc_html( $label ) . '</th><td><code>' . esc_html( $value ) . '</code></td></tr>';
			}
			echo '</tbody></table></details>';
		}
		if ( ! empty( $entry['recheck'] ) ) {
			self::validate_button();
		}
		if ( '' !== $dismiss_code ) {
			self::form_open( 'pxol_dismiss', array(), 'pxol-inline' );
			echo '<input type="hidden" name="pxol_code" value="' . esc_attr( $dismiss_code ) . '">';
			submit_button( __( 'Dismiss', 'pixelated-origin-lock' ), 'link', 'submit', false );
			echo '</form>';
		}
		echo '</div>';
	}

	/**
	 * Turns the plugin's place names in escaped text (changelog items,
	 * error steps) into links, so readme.txt stays plain text but the
	 * admin can jump straight there.
	 *
	 * @param string $html Escaped text.
	 */
	public static function place_links( string $html ): string {
		$places = array(
			'Token permissions (Settings > Key and Cloudflare®)' => TokenPermissions::url(),
			'Settings > Server addresses'        => Admin::url( Admin::PAGE_SETTINGS, array( 'tab' => 'server' ) ),
			'Settings > Method'                  => Admin::url( Admin::PAGE_SETTINGS, array( 'tab' => 'method' ) ),
			'Settings > Other plugins'           => Admin::url( Admin::PAGE_SETTINGS, array( 'tab' => 'plugins' ) ),
			'Settings > Key and Cloudflare®'     => Admin::url( Admin::PAGE_SETTINGS, array( 'tab' => 'key' ) ),
			'Origin Lock > Activity'             => Dashboard::url( Dashboard::ACTIVITY ),
			'Origin Lock > Trends'               => Dashboard::url( Dashboard::TRENDS ),
			'Origin Lock > Checks'               => Dashboard::url( Dashboard::CHECKS ),
			'Origin Lock > Help'                 => Dashboard::url( Dashboard::HELP ),
			// The page's name until 0.9.5, in older changelog items.
			'Origin Lock > Cloudflare® activity' => Dashboard::url( Dashboard::ACTIVITY ),
		);
		$parts = array();
		foreach ( $places as $place => $url ) {
			$key           = "\x00" . count( $parts ) . "\x00";
			$parts[ $key ] = '<a href="' . esc_url( $url ) . '">' . esc_html( $place ) . '</a>';
			$html          = str_replace( esc_html( $place ), $key, $html );
		}
		return strtr( $html, $parts );
	}

	/**
	 * Numbered instruction items. An item is a string, or array( text, link key )
	 * to add a direct link into the Cloudflare dashboard.
	 *
	 * @param array<int, string|array{0: string, 1: string}> $steps Steps.
	 */
	public static function step_items( array $steps ): void {
		foreach ( $steps as $step ) {
			if ( is_array( $step ) ) {
				echo '<li>' . esc_html( $step[0] ) . ' ' . DashboardLinks::html( $step[1] ) . '</li>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Built from escaped parts.
			} else {
				echo '<li>' . esc_html( $step ) . '</li>';
			}
		}
	}

	/**
	 * The messages at the top of the dashboard (Admin::top_messages(), which
	 * the menu bubble counts).
	 */
	public static function top_messages(): void {
		foreach ( Admin::top_messages() as $entry ) {
			if ( 'setup' === $entry ) {
				echo '<div class="notice notice-info inline pxol-cta"><p><strong>' . esc_html__( 'Not set up yet.', 'pixelated-origin-lock' ) . '</strong> ' . esc_html__( 'The setup wizard checks your server, recommends the best options and turns protection on safely, step by step.', 'pixelated-origin-lock' ) . '</p>';
				echo '<p><a class="button button-primary" href="' . esc_url( Admin::url( Admin::PAGE_WIZARD ) ) . '">' . esc_html__( 'Start the setup wizard', 'pixelated-origin-lock' ) . '</a></p></div>';
				continue;
			}
			if ( 'emergency' === $entry ) {
				echo '<div class="notice notice-warning inline"><p><strong>' . esc_html__( 'Emergency switch is on.', 'pixelated-origin-lock' ) . '</strong> ' . esc_html__( 'PXOL_EMERGENCY_DISABLE is set in wp-config.php, so nothing is blocked and the .htaccess rules have been removed. Remove that line to turn protection back on.', 'pixelated-origin-lock' ) . '</p></div>';
				continue;
			}
			self::problem( $entry );
		}
	}

	/**
	 * Every active problem.
	 */
	public static function problems(): void {
		foreach ( Notices::rendered() as $entry ) {
			self::problem( $entry );
		}
	}

	/**
	 * One notice.
	 *
	 * @param array<string, mixed> $entry Catalogue entry.
	 */
	private static function problem( array $entry ): void {
		if ( Changelog::NOTICE === $entry['code'] ) {
			self::update_notice( $entry );
			return;
		}
		self::error_entry( $entry, $entry['code'] );
	}

	/**
	 * The "updated" notice: the new release's changes, highlighted ones
	 * first, with a link to the full changelog on the dashboard.
	 *
	 * @param array<string, mixed> $entry Catalogue entry.
	 */
	public static function update_notice( array $entry ): void {
		$context  = Notices::all()[ Changelog::NOTICE ]['context'] ?? array();
		$releases = Changelog::since( (string) ( $context['from'] ?? '' ) );
		echo '<div class="notice notice-info inline pxol-problem pxol-update-notice">';
		echo '<p><strong>' . esc_html( $entry['title'] ) . '</strong></p>';
		if ( $releases ) {
			echo '<p>' . esc_html( $entry['explanation'] ) . '</p>';
			foreach ( $releases as $release ) {
				if ( count( $releases ) > 1 ) {
					/* translators: %s: version number */
					echo '<h4 class="pxol-release-heading">' . esc_html( sprintf( __( 'Version %s', 'pixelated-origin-lock' ), $release['version'] ) ) . '</h4>';
				}
				$items = $release['items'];
				usort( $items, static fn( $a, $b ) => (int) $b['highlight'] <=> (int) $a['highlight'] );
				self::changelog_items( $items );
			}
		}
		echo '<p><a href="' . esc_url( Dashboard::url( Dashboard::HELP ) . '#pxol-changelog' ) . '">' . esc_html__( 'See every release in the changelog', 'pixelated-origin-lock' ) . '</a></p>';
		self::form_open( 'pxol_dismiss', array(), 'pxol-inline' );
		echo '<input type="hidden" name="pxol_code" value="' . esc_attr( Changelog::NOTICE ) . '">';
		submit_button( __( 'Dismiss', 'pixelated-origin-lock' ), 'link', 'submit', false );
		echo '</form></div>';
	}

	/**
	 * A release's changes as a list: a label for the kind of change, and
	 * highlighted items marked as likely to affect people.
	 *
	 * @param array<int, array{text: string, type: string, highlight: bool}> $items Items.
	 */
	public static function changelog_items( array $items ): void {
		$labels = array(
			'new'      => array( __( 'New', 'pixelated-origin-lock' ), 'pxol-badge-good' ),
			'changed'  => array( __( 'Changed', 'pixelated-origin-lock' ), 'pxol-badge-warn' ),
			'removed'  => array( __( 'Removed', 'pixelated-origin-lock' ), 'pxol-badge-warn' ),
			'fixed'    => array( __( 'Fixed', 'pixelated-origin-lock' ), '' ),
			'security' => array( __( 'Security', 'pixelated-origin-lock' ), 'pxol-badge-warn' ),
		);
		echo '<ul class="pxol-changes">';
		foreach ( $items as $item ) {
			echo '<li' . ( $item['highlight'] ? ' class="is-highlight"' : '' ) . '>';
			if ( $item['highlight'] ) {
				echo '<span class="pxol-badge pxol-badge-attention">' . esc_html__( 'Affects you', 'pixelated-origin-lock' ) . '</span> ';
			}
			if ( isset( $labels[ $item['type'] ] ) ) {
				echo '<span class="pxol-badge ' . esc_attr( $labels[ $item['type'] ][1] ) . '">' . esc_html( $labels[ $item['type'] ][0] ) . '</span> ';
			}
			echo self::place_links( esc_html( $item['text'] ) ) . '</li>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Escaped, then links added.
		}
		echo '</ul>';
	}

	/**
	 * The dashboard's changelog card: the running release open, older ones
	 * folded away.
	 */
	public static function changelog_card(): void {
		$releases = Changelog::releases();
		echo '<div class="pxol-card pxol-wide" id="pxol-changelog">';
		echo '<h2>' . esc_html__( 'Changelog', 'pixelated-origin-lock' ) . '</h2>';
		if ( ! $releases ) {
			echo '<p>' . esc_html__( 'The changelog could not be read.', 'pixelated-origin-lock' ) . '</p></div>';
			return;
		}
		echo '<p class="description">' . esc_html__( 'Items marked "Affects you" change what you see or may need you to do something.', 'pixelated-origin-lock' ) . '</p>';
		$shown = 0;
		foreach ( $releases as $release ) {
			if ( version_compare( $release['version'], \Pixelated\OriginLock\VERSION, '>' ) ) {
				continue; // Not installed yet.
			}
			$installed = version_compare( $release['version'], \Pixelated\OriginLock\VERSION, '==' );
			$open      = 0 === $shown;
			echo '<details class="pxol-release"' . ( $open ? ' open' : '' ) . '><summary><strong>' . esc_html( $release['version'] ) . '</strong>';
			if ( $installed ) {
				echo ' <span class="pxol-badge pxol-badge-good">' . esc_html__( 'Installed', 'pixelated-origin-lock' ) . '</span>';
			}
			$highlights = count( array_filter( $release['items'], static fn( $i ) => $i['highlight'] ) );
			if ( $highlights ) {
				/* translators: %d: number of items */
				echo ' <span class="pxol-badge pxol-badge-attention">' . esc_html( sprintf( _n( '%d affects you', '%d affect you', $highlights, 'pixelated-origin-lock' ), $highlights ) ) . '</span>';
			}
			echo '</summary>';
			self::changelog_items( $release['items'] );
			echo '</details>';
			++$shown;
		}
		echo '</div>';
	}

	/**
	 * Open an admin-post form for an action.
	 *
	 * @param string   $action Action.
	 * @param string[] $fields Settings fields the form contains.
	 * @param string   $css    CSS class.
	 * @param string   $id     Form id, so buttons elsewhere can submit it.
	 * @param string   $confirm Question to ask before submitting (with the pxol-confirm class).
	 */
	public static function form_open( string $action, array $fields = array(), string $css = '', string $id = '', string $confirm = '' ): void {
		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" class="' . esc_attr( $css ) . '"' . ( '' !== $id ? ' id="' . esc_attr( $id ) . '"' : '' ) . ( '' !== $confirm ? ' data-pxol-confirm="' . esc_attr( $confirm ) . '"' : '' ) . '>';
		Actions::fields( $action );
		// phpcs:disable WordPress.Security.NonceVerification.Recommended -- Navigation values only.
		$args = array();
		foreach ( array( 'step', 'tab', 'level', 'channel', 's', 'paged', FixPanel::PARAM ) as $arg ) {
			if ( isset( $_GET[ $arg ] ) ) {
				$args[ $arg ] = sanitize_text_field( wp_unslash( $_GET[ $arg ] ) );
			}
		}
		$page = isset( $_GET['page'] ) ? sanitize_key( wp_unslash( $_GET['page'] ) ) : Admin::PAGE_DASHBOARD;
		// phpcs:enable
		$return = Admin::url( $page, $args );
		echo '<input type="hidden" name="_pxol_return" value="' . esc_attr( $return ) . '">';
		if ( $fields ) {
			echo '<input type="hidden" name="pxol_fields" value="' . esc_attr( implode( ',', $fields ) ) . '">';
		}
	}

	/**
	 * A one-button form.
	 *
	 * @param string                $action Action.
	 * @param string                $label  Button label.
	 * @param string                $type   primary|secondary|link-delete.
	 * @param array<string, string> $hidden Extra hidden inputs.
	 * @param bool|string           $confirm Ask for confirmation first (a string is the question to ask).
	 * @param string                $icon    Dashicon name (without "dashicons-") shown before the label.
	 */
	public static function button( string $action, string $label, string $type = 'secondary', array $hidden = array(), $confirm = false, string $icon = '' ): void {
		self::form_open( $action, array(), 'pxol-inline' . ( $confirm ? ' pxol-confirm' : '' ), '', is_string( $confirm ) ? $confirm : '' );
		foreach ( $hidden as $name => $value ) {
			echo '<input type="hidden" name="' . esc_attr( $name ) . '" value="' . esc_attr( $value ) . '">';
		}
		if ( '' !== $icon ) {
			echo '<button type="submit" name="submit" class="button button-' . esc_attr( $type ) . ' pxol-icon-button"><span class="dashicons dashicons-' . esc_attr( $icon ) . '" aria-hidden="true"></span> ' . esc_html( $label ) . '</button>';
		} else {
			submit_button( $label, $type, 'submit', false );
		}
		echo '</form> ';
	}

	/**
	 * Cloudflare security checks: one row per check, the ones that need a
	 * look first, with hidden checks folded away. Only when connected.
	 */
	public static function security_checks_card(): void {
		if ( ! Connector::connected() ) {
			return;
		}
		$last   = SecurityChecks::last();
		$checks = SecurityChecks::checks( $last );
		$shown  = array_filter( $checks, static fn( $c ) => ! $c['hidden'] );
		$hidden = array_filter( $checks, static fn( $c ) => $c['hidden'] );
		$badges = array(
			SecurityChecks::LOOK        => 'pxol-badge-warn',
			SecurityChecks::SUGGESTED   => 'pxol-badge-info',
			SecurityChecks::OPTIONAL    => 'pxol-badge-info',
			SecurityChecks::OK          => 'pxol-badge-good',
			SecurityChecks::NOT_CHECKED => 'pxol-badge-off',
		);
		$row    = static function ( array $check, bool $is_hidden ) use ( $badges ): void {
			echo '<tr><td class="pxol-nowrap"><span class="pxol-badge ' . esc_attr( $badges[ $check['status'] ] ?? 'pxol-badge-off' ) . '">' . esc_html( SecurityChecks::status_label( $check['status'] ) ) . '</span></td>';
			echo '<td><strong>' . esc_html( $check['title'] ) . '</strong>' . ( $check['may_cost'] ? ' <span class="pxol-badge pxol-badge-off">' . esc_html__( 'May need a paid plan', 'pixelated-origin-lock' ) . '</span>' : '' ) . '<br>' . esc_html( $check['meaning'] );
			$links = array();
			if ( '' !== $check['fix'] && ( SecurityChecks::OK !== $check['status'] || Fixes::SECURITY_TXT === $check['fix'] || Fixes::fixed( $check['fix'] ) ) ) {
				$links[] = '<a href="' . esc_url( FixPanel::url( $check['fix'] ) ) . '"><strong>' . esc_html( SecurityChecks::OK === $check['status'] ? __( 'Change or undo it', 'pixelated-origin-lock' ) : __( 'Fix it from here', 'pixelated-origin-lock' ) ) . '</strong></a>';
			}
			if ( '' !== $check['link'] ) {
				$links[] = DashboardLinks::html( $check['link'] );
			}
			if ( '' !== ( $check['url'] ?? '' ) ) {
				$links[] = '<a class="pxol-cf-link" href="' . esc_url( $check['url'] ) . '" target="_blank" rel="noopener noreferrer">' . esc_html( $check['url_label'] ) . ' <span class="dashicons dashicons-external" aria-hidden="true"></span><span class="screen-reader-text"> ' . esc_html__( '(opens in a new tab)', 'pixelated-origin-lock' ) . '</span></a>';
			}
			if ( 'activity' === $check['page'] ) {
				$links[] = '<a href="' . esc_url( Dashboard::url( Dashboard::ACTIVITY ) ) . '">' . esc_html__( 'Open Activity', 'pixelated-origin-lock' ) . '</a>';
			} elseif ( 'permissions' === $check['page'] ) {
				$links[] = TokenPermissions::link();
			}
			if ( $links ) {
				echo '<br><span class="pxol-links">' . implode( ' ', $links ) . '</span>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Built from escaped parts.
			}
			$guide = SecurityChecks::OK !== $check['status'] ? FindingGuide::get( $check['guide'] ) : null;
			if ( $guide ) {
				echo '<details class="pxol-details"><summary>' . esc_html__( 'What to do', 'pixelated-origin-lock' ) . '<span class="screen-reader-text">: ' . esc_html( $check['title'] ) . '</span></summary>';
				FixPanel::notes( $guide );
				FixPanel::steps( $guide );
				echo '</details>';
			}
			echo '</td><td class="pxol-nowrap">';
			if ( SecurityChecks::OK !== $check['status'] ) {
				self::button(
					'pxol_check_visibility',
					$is_hidden ? __( 'Show', 'pixelated-origin-lock' ) : __( 'Hide', 'pixelated-origin-lock' ),
					'small',
					array(
						'pxol_check' => $check['id'],
						'pxol_hide'  => $is_hidden ? '' : '1',
					)
				);
			}
			echo '</td></tr>';
		};

		echo '<div class="pxol-card pxol-wide pxol-security-checks" id="pxol-security-checks"><h2>' . esc_html__( 'Cloudflare® security checks', 'pixelated-origin-lock' ) . '</h2>';
		echo '<p class="description">' . esc_html__( 'How your Cloudflare® settings protect this site, with the findings from Cloudflare® Security Insights. Nothing changes unless you apply a fix yourself. Hide a check that does not apply to this site.', 'pixelated-origin-lock' ) . '</p>';
		echo '<div class="pxol-checks-body" aria-live="polite">';
		if ( ! $last ) {
			echo '<p>' . esc_html__( 'Not checked yet. Choose "Check now" to read your Cloudflare® settings.', 'pixelated-origin-lock' ) . '</p>';
		} elseif ( ! empty( $last['error'] ) ) {
			self::error_entry( ErrorCatalog::get( (string) $last['error'] ) );
		} else {
			echo '<table class="widefat striped pxol-checks"><tbody>';
			foreach ( $shown as $check ) {
				$row( $check, false );
			}
			echo '</tbody></table>';
			if ( $hidden ) {
				/* translators: %d: number of hidden checks */
				echo '<details class="pxol-details" data-pxol-hidden><summary>' . esc_html( sprintf( _n( 'Hidden checks (%d)', 'Hidden checks (%d)', count( $hidden ), 'pixelated-origin-lock' ), count( $hidden ) ) ) . '</summary><table class="widefat striped pxol-checks"><tbody>';
				foreach ( $hidden as $check ) {
					$row( $check, true );
				}
				echo '</tbody></table></details>';
			}
			/* translators: %s: time since */
			echo '<p class="description">' . esc_html( sprintf( __( 'Checked %s ago. Checked again every day.', 'pixelated-origin-lock' ), human_time_diff( (int) $last['time'] ) ) ) . '</p>';
		}
		echo '</div><p>';
		self::check_now_button();
		echo '</p></div>';
	}

	/**
	 * A rule under "Top rules": its name, linking to its requests under
	 * "Latest", then what it is about and a link to the most useful page
	 * about it.
	 *
	 * @param string                                                                    $rule    Rule name.
	 * @param array{text: string, cves: array<string, string>, docs: string, own: bool} $context From RuleContext::of().
	 * @param bool                                                                      $manager Whether to link into the Cloudflare dashboard.
	 */
	public static function rule( string $rule, array $context, bool $manager ): void {
		$links = array();
		foreach ( $context['cves'] as $cve => $url ) {
			/* translators: %s: CVE number */
			$links[] = array( $url, sprintf( __( 'About %s', 'pixelated-origin-lock' ), $cve ) );
		}
		if ( $context['own'] && $manager ) {
			$links = array( array( DashboardLinks::url( DashboardLinks::SECURITY_RULES ), __( 'See your rules in Cloudflare®', 'pixelated-origin-lock' ) ) );
		} elseif ( ! $links && '' !== $context['docs'] ) {
			$links[] = array( $context['docs'], __( 'Cloudflare® documentation', 'pixelated-origin-lock' ) );
		}
		$links = array_filter( $links, static fn( $link ) => '' !== $link[0] );
		self::latest_link( array( 'rule' => $rule ), $rule );
		if ( '' !== $context['text'] || $links ) {
			echo '<span class="pxol-rule-note">' . esc_html( $context['text'] );
			foreach ( $links as $link ) {
				echo ' ' . self::external_link( $link[0], $link[1] ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- external_link() escapes its parts.
			}
			echo '</span>';
		}
	}

	/**
	 * A link to matching requests under "Latest" on the Activity tab.
	 *
	 * @param array<string, string> $fields EventFilter fields.
	 * @param string                $label  Text.
	 * @param bool                  $code   Whether the text is code, such as a path.
	 */
	public static function latest_link( array $fields, string $label, bool $code = false ): void {
		$fields += array( 'when' => (string) WEEK_IN_SECONDS ); // The lists cover 7 days, "Latest" more.
		echo '<a class="pxol-show-latest" href="' . esc_url( LatestTable::url( new EventFilter( $fields ) ) ) . '" title="' . esc_attr__( 'Show these requests under "Latest"', 'pixelated-origin-lock' ) . '">' . ( $code ? '<code>' : '' ) . esc_html( $label ) . ( $code ? '</code>' : '' ) . '</a>';
	}

	/**
	 * A link in a new tab.
	 *
	 * @param string $url   Address.
	 * @param string $label Text.
	 */
	private static function external_link( string $url, string $label ): string {
		return '<a class="pxol-cf-link" href="' . esc_url( $url ) . '" target="_blank" rel="noopener noreferrer">' . esc_html( $label ) . '&nbsp;<span class="dashicons dashicons-external" aria-hidden="true"></span><span class="screen-reader-text"> ' . esc_html__( '(opens in a new tab)', 'pixelated-origin-lock' ) . '</span></a>';
	}

	/**
	 * "Token permissions": what each of the API token's permissions is for,
	 * whether it works, and how to add a missing one. Every message about a
	 * missing permission links here. Only when connected.
	 */
	public static function token_permissions_card(): void {
		if ( ! Connector::connected() ) {
			return;
		}
		$all     = TokenPermissions::all();
		$missing = TokenPermissions::missing();
		$badges  = array(
			TokenPermissions::OK      => 'pxol-badge-good',
			TokenPermissions::MISSING => 'pxol-badge-warn',
			TokenPermissions::UNKNOWN => 'pxol-badge-off',
		);
		echo '<div class="pxol-card" id="' . esc_attr( TokenPermissions::ANCHOR ) . '"><h2>' . esc_html__( 'Token permissions', 'pixelated-origin-lock' ) . '</h2>';
		echo '<p>' . esc_html__( 'Blocking needs only the first two permissions. The others are optional and only let the plugin read: they turn on the security checks, the SSL/TLS mode check and Cloudflare® activity.', 'pixelated-origin-lock' ) . '</p>';
		echo '<table class="widefat striped pxol-table pxol-permissions"><thead><tr><th>' . esc_html__( 'Permission', 'pixelated-origin-lock' ) . '</th><th>' . esc_html__( 'Used for', 'pixelated-origin-lock' ) . '</th><th>' . esc_html__( 'Status', 'pixelated-origin-lock' ) . '</th></tr></thead><tbody>';
		foreach ( $all as $permission ) {
			$need = $permission['required'] ? __( 'Required', 'pixelated-origin-lock' ) : __( 'Optional', 'pixelated-origin-lock' );
			/* translators: 1: section of the Cloudflare token form, e.g. "Analytics & Logs", 2: Required or Optional */
			echo '<tr><td><strong>' . esc_html( $permission['row'] . ': ' . $permission['level'] ) . '</strong><br><span class="description">' . esc_html( sprintf( __( 'Under %1$s. %2$s', 'pixelated-origin-lock' ), $permission['group'], $need ) ) . '</span></td>';
			echo '<td>' . esc_html( $permission['purpose'] ) . '</td>';
			echo '<td class="pxol-nowrap"><span class="pxol-badge ' . esc_attr( $badges[ $permission['status'] ] ) . '">' . esc_html( TokenPermissions::status_label( $permission['status'] ) ) . '</span></td></tr>';
		}
		echo '</tbody></table>';

		$site = (string) wp_parse_url( home_url(), PHP_URL_HOST );
		$adds = $missing ? $missing : array_values( array_filter( $all, static fn( $p ) => ! $p['required'] ) );
		echo $missing ? '<h3>' . esc_html__( 'How to add the missing permissions', 'pixelated-origin-lock' ) . '</h3>' : '<details class="pxol-details"><summary>' . esc_html__( 'How to add a permission', 'pixelated-origin-lock' ) . '</summary>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Escaped parts.
		echo '<ol class="pxol-steps">';
		$steps = array(
			array( __( 'Log in to Cloudflare® and go to your API tokens:', 'pixelated-origin-lock' ), DashboardLinks::API_TOKENS ),
			/* translators: %s: site hostname */
			sprintf( __( 'Find the token for this site (normally named "Origin Lock - %s"), open the "..." menu next to it and choose "Edit".', 'pixelated-origin-lock' ), $site ),
		);
		foreach ( $adds as $permission ) {
			/* translators: 1: permission row, e.g. "Analytics", 2: section, e.g. "Analytics & Logs", 3: box to tick, "Read" or "Edit" */
			$steps[] = sprintf( __( 'Under Permissions, type "%1$s" in the "Search for permission groups..." field, and tick "%3$s" in the "%1$s" row (under %2$s).', 'pixelated-origin-lock' ), $permission['row'], $permission['group'], $permission['level'] );
		}
		$steps[] = __( 'Choose "Continue to summary", then "Update token". The token itself stays the same, so there is nothing to change here.', 'pixelated-origin-lock' );
		$steps[] = __( 'Come back here and choose "Check permissions".', 'pixelated-origin-lock' );
		self::step_items( $steps );
		echo '</ol>';
		echo $missing ? '' : '</details>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Fixed markup.
		echo '<p>';
		self::button( 'pxol_check_permissions', __( 'Check permissions', 'pixelated-origin-lock' ), $missing ? 'primary' : 'secondary', array(), false, 'update' );
		echo '</p></div>';
	}

	/**
	 * What a Ray ID lookup found, in plain words: on the Cloudflare activity
	 * page, and in its pop-up (Actions::lookup_ray_ajax()).
	 *
	 * @param string $input Ray ID as typed or pasted.
	 */
	public static function ray_result( string $input ): void {
		try {
			$lookup  = Activity::lookup_ray( $input );
			$verdict = Activity::explain( $lookup );
		} catch ( OriginLockException $e ) {
			self::error_entry( ErrorCatalog::get( $e->error_code(), $e->context() ) );
			return;
		}
		echo '<div class="pxol-ray-result">';
		echo '<p class="pxol-ray-headline"><strong>' . esc_html( $verdict['headline'] ) . '</strong></p>';
		if ( $lookup['found'] ) {
			$when  = $verdict['when'] ? wp_date( get_option( 'date_format' ) . ' H:i', $verdict['when'] ) . ' (' . sprintf( /* translators: %s: time since */ __( '%s ago', 'pixelated-origin-lock' ), human_time_diff( $verdict['when'] ) ) . ')' : '';
			$facts = array(
				__( 'When', 'pixelated-origin-lock' )    => $when,
				__( 'Request', 'pixelated-origin-lock' ) => trim( $verdict['method'] . ' ' . $verdict['path'] ),
				__( 'Part of the site', 'pixelated-origin-lock' ) => BlockExplainer::part_label( BlockExplainer::part( $verdict['path'] ) ),
				__( 'From', 'pixelated-origin-lock' )    => Activity::country_name( $verdict['country'] ),
				__( 'IP address', 'pixelated-origin-lock' ) => $verdict['ip'],
				__( 'Browser', 'pixelated-origin-lock' ) => UserAgent::label( $verdict['agent'] ),
				__( 'Rule', 'pixelated-origin-lock' )    => $verdict['rule'],
				__( 'Ray ID™', 'pixelated-origin-lock' ) => $lookup['ray'],
			);
			echo '<table class="widefat striped pxol-facts"><tbody>';
			foreach ( array_filter( $facts, 'strlen' ) as $name => $value ) {
				echo '<tr><th>' . esc_html( $name ) . '</th><td>' . esc_html( $value ) . '</td></tr>';
			}
			echo '</tbody></table>';
		}
		echo '<p>' . esc_html( $verdict['advice'] ) . '</p>';
		if ( $lookup['event'] ) {
			self::original_values( $lookup['event'] );
		}
		if ( ! \Pixelated\OriginLock\Access::current_user_can() ) {
			// Administrators who do not manage the plugin get no links into Cloudflare.
			echo '</div>';
			return;
		}
		if ( $lookup['found'] ) {
			echo '<p><a class="pxol-cf-link" href="' . esc_url( DashboardLinks::event_url( $lookup['ray'] ) ) . '" target="_blank" rel="noopener noreferrer">' . esc_html__( 'Open this event in Cloudflare®', 'pixelated-origin-lock' ) . ' <span class="dashicons dashicons-external" aria-hidden="true"></span><span class="screen-reader-text"> ' . esc_html__( '(opens in a new tab)', 'pixelated-origin-lock' ) . '</span></a></p>';
		} else {
			echo '<p>' . DashboardLinks::html( DashboardLinks::SECURITY_EVENTS, __( 'Open Security Events in Cloudflare®', 'pixelated-origin-lock' ) ) . '</p>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Escaped in html().
		}
		echo '</div>';
	}

	/**
	 * What Cloudflare itself recorded about a request, folded away: its own
	 * field names and values, for people who want to look them up.
	 *
	 * @param array<string, mixed> $event   Stored event.
	 * @param string               $request The request, to tell several of these apart for screen readers.
	 */
	public static function original_values( array $event, string $request = '' ): void {
		echo '<details class="pxol-original"><summary>' . esc_html__( 'Original Cloudflare® values', 'pixelated-origin-lock' );
		echo '' !== $request ? '<span class="screen-reader-text">: ' . esc_html( $request ) . '</span>' : '';
		echo '</summary><dl>';
		foreach ( Activity::original( $event ) as $field => $value ) {
			echo '<dt>' . esc_html( $field ) . '</dt><dd><code>' . esc_html( $value ) . '</code></dd>';
		}
		echo '</dl></details>';
	}

	/**
	 * "Check now": runs every check again.
	 */
	public static function check_now_button(): void {
		self::button( 'pxol_detect', __( 'Check now', 'pixelated-origin-lock' ), 'secondary', array(), false, 'update' );
	}

	/**
	 * Runs the checks again from a box that asked the person to change
	 * something, so they can see straight away whether it worked.
	 */
	public static function validate_button(): void {
		self::button( 'pxol_detect', __( 'Validate your changes', 'pixelated-origin-lock' ), 'primary', array(), false, 'yes-alt' );
	}

	/**
	 * Radio-button choice with its full explanation.
	 *
	 * @param string $name        Field name (settings key).
	 * @param string $value       This option's value.
	 * @param string $current     Current value.
	 * @param string $guide_key   Key in Guide::options().
	 * @param bool   $recommended Whether to mark it recommended.
	 * @param string $disabled    Reason it is unavailable, or ''.
	 * @param bool   $required    Whether a choice is required to submit the form.
	 */
	public static function choice( string $name, string $value, string $current, string $guide_key, bool $recommended, string $disabled = '', bool $required = false ): void {
		$guide = Guide::options()[ $guide_key ];
		$id    = 'pxol-' . $name . '-' . $value;
		echo '<div class="pxol-choice' . ( $disabled ? ' is-disabled' : '' ) . ( $current === $value ? ' is-selected' : '' ) . '">';
		printf(
			'<label for="%1$s"><input type="radio" id="%1$s" name="pxol[%2$s]" value="%3$s" %4$s %5$s %6$s> <strong>%7$s</strong></label>',
			esc_attr( $id ),
			esc_attr( $name ),
			esc_attr( $value ),
			checked( $current, $value, false ),
			disabled( '' !== $disabled, true, false ),
			$required && '' === $disabled ? 'required' : '',
			esc_html( $guide['title'] )
		);
		if ( $recommended ) {
			echo ' <span class="pxol-badge pxol-badge-good">' . esc_html__( 'Recommended', 'pixelated-origin-lock' ) . '</span>';
		}
		if ( $disabled ) {
			echo '<p class="pxol-disabled-reason"><span class="dashicons dashicons-lock"></span> ' . esc_html( $disabled ) . '</p>';
		}
		self::explain( $guide );
		echo '</div>';
	}

	/**
	 * The method checks: the secret header and Cloudflare's IP addresses,
	 * each a checkbox, so one or both can be used. Both are recommended when
	 * the IP check works on this server.
	 *
	 * @param string               $current   Saved method (key, ip, both), or '' for none ticked.
	 * @param array<string, mixed> $recommend Guide::recommend().
	 */
	public static function method_choices( string $current, array $recommend ): void {
		$ip_available = (bool) $recommend['ip_available'];
		$both         = Settings::METHOD_BOTH === $recommend['method'];
		echo '<p>' . esc_html__( 'Tick one or both. With both ticked, a request has to pass both checks.', 'pixelated-origin-lock' ) . '</p>';
		// Always posted, so unticking both boxes is reported instead of ignored.
		echo '<input type="hidden" name="pxol[method][]" value="">';
		$checks = array(
			Settings::METHOD_KEY => array( 'method_key', '' !== $current && Settings::uses_key( $current ), '' ),
			Settings::METHOD_IP  => array( 'method_ip', '' !== $current && Settings::uses_ip( $current ), $ip_available ? '' : __( 'Not available: your server has not been configured to support this method.', 'pixelated-origin-lock' ) ),
		);
		foreach ( $checks as $value => list( $guide_key, $ticked, $disabled ) ) {
			$guide = Guide::options()[ $guide_key ];
			$id    = 'pxol-method-' . $value;
			echo '<div class="pxol-choice' . ( $disabled ? ' is-disabled' : '' ) . ( $ticked && ! $disabled ? ' is-selected' : '' ) . '">';
			printf(
				'<label for="%1$s"><input type="checkbox" id="%1$s" name="pxol[method][]" value="%2$s" %3$s %4$s> <strong>%5$s</strong></label>',
				esc_attr( $id ),
				esc_attr( $value ),
				checked( $ticked && ! $disabled, true, false ),
				disabled( '' !== $disabled, true, false ),
				esc_html( $guide['title'] )
			);
			if ( ( $both && ! $disabled ) || ( ! $both && Settings::METHOD_KEY === $value ) ) {
				echo ' <span class="pxol-badge pxol-badge-good">' . esc_html( $both ? __( 'Recommended: tick both', 'pixelated-origin-lock' ) : __( 'Recommended', 'pixelated-origin-lock' ) ) . '</span>';
			}
			if ( $disabled ) {
				echo '<p class="pxol-disabled-reason"><span class="dashicons dashicons-lock"></span> ' . esc_html( $disabled ) . '</p>';
			}
			self::explain( $guide );
			echo '</div>';
		}
		echo '<p class="pxol-reason">' . esc_html( $recommend['reasons']['method'] ) . '</p>';
	}

	/**
	 * What / why / pros / cons for a guide entry.
	 *
	 * @param array<string, mixed> $guide Guide entry.
	 */
	public static function explain( array $guide ): void {
		echo '<p>' . esc_html( $guide['what'] ) . '</p>';
		echo '<p><em>' . esc_html( $guide['why'] ) . '</em></p>';
		echo '<div class="pxol-proscons"><div><h4>' . esc_html__( 'Pros', 'pixelated-origin-lock' ) . '</h4><ul class="pxol-pros">';
		foreach ( $guide['pros'] as $pro ) {
			echo '<li>' . esc_html( $pro ) . '</li>';
		}
		echo '</ul></div><div><h4>' . esc_html__( 'Cons', 'pixelated-origin-lock' ) . '</h4><ul class="pxol-cons">';
		foreach ( $guide['cons'] as $con ) {
			echo '<li>' . esc_html( $con ) . '</li>';
		}
		echo '</ul></div></div>';
	}

	/**
	 * A read-only value with a copy button (and show/hide for secrets).
	 *
	 * @param string $value  Value.
	 * @param bool   $secret Hide until revealed.
	 */
	public static function copy_field( string $value, bool $secret = false ): void {
		echo '<span class="pxol-copy">';
		printf(
			'<input type="%s" readonly class="regular-text code pxol-copy-value" value="%s">',
			$secret ? 'password' : 'text',
			esc_attr( $value )
		);
		if ( $secret ) {
			echo ' <button type="button" class="button pxol-toggle">' . esc_html__( 'Show', 'pixelated-origin-lock' ) . '</button>';
		}
		echo ' <button type="button" class="button pxol-copy-button">' . esc_html__( 'Copy', 'pixelated-origin-lock' ) . '</button>';
		echo '</span>';
	}

	/**
	 * Copyable block of code.
	 *
	 * @param string $code Code.
	 */
	public static function code_block( string $code ): void {
		echo '<div class="pxol-code"><pre>' . esc_html( $code ) . '</pre><button type="button" class="button pxol-copy-button">' . esc_html__( 'Copy', 'pixelated-origin-lock' ) . '</button><textarea class="pxol-copy-value" hidden readonly>' . esc_textarea( $code ) . '</textarea></div>';
	}

	/**
	 * Detection results summary.
	 *
	 * @param array<string, mixed>|null $detection Results.
	 */
	public static function detection_summary( ?array $detection ): void {
		if ( ! $detection ) {
			echo '<p>' . esc_html__( 'Checks have not been run yet.', 'pixelated-origin-lock' ) . '</p>';
			return;
		}
		$rows = array(
			__( 'Web server', 'pixelated-origin-lock' ) => \Pixelated\OriginLock\Server\Environment::label( (string) $detection['server'] ),
			__( 'Behind Cloudflare®', 'pixelated-origin-lock' ) => self::yes_no( $detection['behind_cf'] ),
			__( 'Outgoing connections', 'pixelated-origin-lock' ) => self::yes_no( $detection['egress'] ),
			__( 'Server replaces the Cloudflare® address', 'pixelated-origin-lock' ) => self::rewrite_label( $detection ),
			__( '.htaccess', 'pixelated-origin-lock' )  => self::htaccess_label( (array) $detection['htaccess'] ),
			__( 'Checked', 'pixelated-origin-lock' )    => wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), (int) $detection['time'] ),
		);
		echo '<table class="widefat striped pxol-table"><tbody>';
		foreach ( $rows as $label => $value ) {
			echo '<tr><th>' . esc_html( $label ) . '</th><td>' . ( $value instanceof \Stringable ? (string) $value : esc_html( (string) $value ) ) . '</td></tr>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Stringable values are built from escaped parts.
		}
		echo '</tbody></table>';
		if ( ! empty( $detection['evidence'] ) ) {
			echo '<p><strong>' . esc_html__( 'How Cloudflare® was detected:', 'pixelated-origin-lock' ) . '</strong></p><ul class="ul-disc">';
			foreach ( $detection['evidence'] as $line ) {
				echo '<li>' . esc_html( $line ) . '</li>';
			}
			echo '</ul>';
		}
	}

	/**
	 * "Server rewrites visitor IPs" value, with an explanation of who can change
	 * the server setting.
	 *
	 * @param array<string, mixed> $detection Detection results.
	 */
	private static function rewrite_label( array $detection ): \Stringable {
		if ( empty( $detection['ip_rewrite'] ) ) {
			return new Html( esc_html__( 'No', 'pixelated-origin-lock' ) );
		}
		$help = self::help_popover(
			'pxol-rewrite-help',
			__( 'This is a web server setting. It is normally set by your hosting company, and can only be changed by someone with administrator access to the web server, such as your host or a systems administrator.', 'pixelated-origin-lock' )
		);
		$kept = '' !== (string) ( $detection['peer_var'] ?? '' )
			/* translators: %s: server variable name, e.g. PROXY_REMOTE_ADDR */
			? '<br><span class="pxol-small">' . esc_html( sprintf( __( 'The Cloudflare® address is still available to WordPress (%s), so the IP check works in WordPress.', 'pixelated-origin-lock' ), (string) $detection['peer_var'] ) ) . '</span>'
			: '';
		if ( 'litespeed' === ( $detection['rewrite_by'] ?? '' ) ) {
			/* translators: %s: help icon */
			return new Html( sprintf( esc_html__( 'Yes, by LiteSpeed\'s "Use Client IP in Header" %s setting', 'pixelated-origin-lock' ), $help ) . $kept );
		}
		/* translators: 1: what rewrites the address, 2: help icon */
		return new Html( sprintf( esc_html__( 'Yes, by %1$s %2$s', 'pixelated-origin-lock' ), esc_html( (string) $detection['rewrite_via'] ), $help ) . $kept );
	}

	/**
	 * A "?" button that opens a short explanation (HTML popover, no script needed).
	 *
	 * @param string $id   Unique element ID.
	 * @param string $text Explanation.
	 */
	public static function help_popover( string $id, string $text ): string {
		return '<button type="button" class="pxol-help" popovertarget="' . esc_attr( $id ) . '" aria-label="' . esc_attr__( 'More information', 'pixelated-origin-lock' ) . '"><span class="dashicons dashicons-editor-help" aria-hidden="true"></span></button>'
			. '<span id="' . esc_attr( $id ) . '" popover class="pxol-popover">' . esc_html( $text ) . '</span>';
	}

	/**
	 * Roles and users who may manage the plugin (inside an open form).
	 */
	public static function access_fields(): void {
		$settings = Settings::all();
		echo '<p>' . esc_html__( 'Leave both lists empty to allow all administrators. If you choose roles or users, only they can see and change Origin Lock, and they receive its email alerts. You cannot remove yourself.', 'pixelated-origin-lock' ) . '</p>';
		echo '<table class="form-table" role="presentation"><tbody><tr><th scope="row">' . esc_html__( 'Roles', 'pixelated-origin-lock' ) . '</th><td>';
		// Administrator-level roles, and any role already chosen (kept so it can be unticked).
		$names = wp_roles()->get_names();
		$roles = Access::admin_roles();
		foreach ( $settings['access_roles'] as $role ) {
			if ( isset( $names[ $role ] ) ) {
				$roles[ $role ] = $names[ $role ];
			}
		}
		foreach ( $roles as $role => $name ) {
			echo '<label><input type="checkbox" name="pxol[access_roles][]" value="' . esc_attr( $role ) . '" ' . checked( in_array( $role, $settings['access_roles'], true ), true, false ) . '> ' . esc_html( translate_user_role( $name ) ) . '</label><br>';
		}
		echo '</td></tr><tr><th scope="row">' . esc_html__( 'Users', 'pixelated-origin-lock' ) . '</th><td>';
		$admins = get_users(
			array(
				'capability__in' => array( 'manage_options' ),
				'fields'         => array( 'ID' ),
				'number'         => 200,
			)
		);
		foreach ( array_unique( array_merge( array_map( 'intval', wp_list_pluck( $admins, 'ID' ) ), $settings['access_users'] ) ) as $user_id ) {
			$user = get_userdata( (int) $user_id );
			if ( ! $user ) {
				continue;
			}
			printf(
				'<label><input type="checkbox" name="pxol[access_users][]" value="%1$d" %2$s> %3$s <span class="description">(%4$s)</span></label><br>',
				(int) $user->ID,
				checked( in_array( (int) $user->ID, $settings['access_users'], true ), true, false ),
				esc_html( $user->display_name ),
				esc_html( $user->user_login )
			);
		}
		echo '<p class="description">' . esc_html__( 'Only administrator-level roles and people are listed (those with the "manage_options" capability, including custom roles given it): without a choice here, they are the ones who can manage Origin Lock.', 'pixelated-origin-lock' ) . '</p></td></tr></tbody></table>';
	}

	/**
	 * Automatic updates for Origin Lock, recommended when access is limited
	 * (other administrators cannot update it then).
	 */
	public static function auto_updates_card(): void {
		$restricted = Access::restricted();
		$available  = AutoUpdates::available();
		$on         = AutoUpdates::enabled();
		echo '<div class="pxol-card"><h2>' . esc_html__( 'Automatic updates', 'pixelated-origin-lock' ) . '</h2>';
		if ( $restricted ) {
			echo '<p>' . esc_html__( 'Only the people chosen above can update Origin Lock. With automatic updates on, WordPress installs new versions by itself, so fixes still arrive when none of them are around.', 'pixelated-origin-lock' ) . '</p>';
		} else {
			echo '<p>' . esc_html__( 'With automatic updates on, WordPress installs new versions of Origin Lock by itself.', 'pixelated-origin-lock' ) . '</p>';
		}
		if ( ! $available ) {
			$entry = ErrorCatalog::get( 'auto_updates_unavailable' );
			echo '<p><span class="pxol-badge pxol-badge-warn">' . esc_html( $entry['title'] ) . '</span></p><p>' . esc_html( $entry['explanation'] ) . '</p></div>';
			return;
		}
		if ( $restricted && ! $on ) {
			echo '<p><span class="pxol-badge pxol-badge-good">' . esc_html__( 'Recommended', 'pixelated-origin-lock' ) . '</span></p>';
		}
		echo '<table class="widefat striped pxol-table"><tbody><tr><th>' . esc_html__( 'Status', 'pixelated-origin-lock' ) . '</th><td>' . esc_html( $on ? __( 'On', 'pixelated-origin-lock' ) : __( 'Off', 'pixelated-origin-lock' ) ) . '</td></tr></tbody></table><p>';
		self::button(
			'pxol_auto_updates',
			$on ? __( 'Turn off automatic updates', 'pixelated-origin-lock' ) : __( 'Turn on automatic updates', 'pixelated-origin-lock' ),
			$on ? 'secondary' : 'primary',
			$on ? array() : array( 'pxol_on' => '1' )
		);
		echo '</p></div>';
	}

	/**
	 * ".htaccess debug mode": attach the file as it was before a self-repair
	 * to the alert email. Only does anything when blocking is in .htaccess.
	 */
	public static function htaccess_debug_card(): void {
		$settings = Settings::all();
		$on       = HtaccessDebug::active();
		echo '<div class="pxol-card" id="pxol-htaccess-debug"><h2>' . esc_html__( '.htaccess debug mode', 'pixelated-origin-lock' ) . '</h2>';
		echo '<p>' . esc_html__( 'If something keeps removing or changing the rules, the plugin puts them back and emails the people who manage it. With debug mode on, that email also includes a copy of .htaccess as it was before the fix, so you can see what changed it.', 'pixelated-origin-lock' ) . '</p>';
		echo '<p><span class="pxol-badge pxol-badge-warn">' . esc_html__( 'Use briefly', 'pixelated-origin-lock' ) . '</span> ';
		echo esc_html(
			sprintf(
				/* translators: %d: number of days */
				__( 'The copy is sent by email and can hold sensitive settings from other plugins or your host, such as protected folders, allowed IP addresses or other secrets. Origin Lock\'s own keys are replaced with labels. Turn it on only while you look for the cause; it turns itself off after %d days.', 'pixelated-origin-lock' ),
				HtaccessDebug::DAYS
			)
		) . '</p>';

		if ( ! HtaccessDebug::applies() ) {
			echo '<p class="pxol-disabled-reason"><span class="dashicons dashicons-lock"></span> ' . esc_html__( 'Not used with your settings: blocking happens inside WordPress (Settings > Method), so the plugin does not write or restore .htaccess. This is always the case on Nginx, where the rules are added by your host.', 'pixelated-origin-lock' ) . '</p>';
		} elseif ( ! Settings::uses_key( (string) $settings['method'] ) ) {
			echo '<p class="description">' . esc_html__( 'With the IP address check on its own, Origin Lock\'s rules hold no secret, but the rest of the file is still sent as it is.', 'pixelated-origin-lock' ) . '</p>';
		}
		if ( ! $settings['email_alerts'] ) {
			echo '<p class="description">' . esc_html__( 'Email alerts are off (Settings > Email alerts), so nothing will be sent until they are turned back on.', 'pixelated-origin-lock' ) . '</p>';
		}

		echo '<table class="widefat striped pxol-table"><tbody><tr><th>' . esc_html__( 'Status', 'pixelated-origin-lock' ) . '</th><td>';
		echo esc_html(
			$on
				/* translators: %s: date and time */
				? sprintf( __( 'On until %s', 'pixelated-origin-lock' ), HtaccessDebug::date( HtaccessDebug::until() ) )
				: __( 'Off', 'pixelated-origin-lock' )
		);
		echo '</td></tr></tbody></table><p>';
		if ( $on ) {
			self::button( 'pxol_htaccess_debug', __( 'Turn off .htaccess debug mode', 'pixelated-origin-lock' ), 'primary' );
		} elseif ( HtaccessDebug::applies() ) {
			self::button( 'pxol_htaccess_debug', __( 'Turn on .htaccess debug mode', 'pixelated-origin-lock' ), 'secondary', array( 'pxol_on' => '1' ), __( 'Turn on .htaccess debug mode? For the next 7 days, alert emails about restored .htaccess rules will include a copy of the file, which can hold sensitive settings. Turn it off as soon as you have found the cause.', 'pixelated-origin-lock' ) );
		}
		echo '</p></div>';
	}

	/**
	 * "Connection from Cloudflare to this server" card: Cloudflare's SSL/TLS
	 * mode combined with the certificate this server presents, with the
	 * details of both checks shown in full.
	 */
	public static function connection_card(): void {
		$result = OriginCertificate::last();
		$mode   = SslMode::last();
		$assess = SslMode::assess( $mode, $result );
		if ( ! $result && ! $mode ) {
			return;
		}
		$level = $assess ? $assess['level'] : ( $result ? OriginCertificate::level( $result ) : 'info' );
		$icons = array(
			'good'    => 'yes-alt',
			'warning' => 'warning',
			'error'   => 'dismiss',
			'info'    => 'info-outline',
		);
		if ( $assess ) {
			$headline = $assess['summary'];
			$advice   = $assess['advice'];
		} elseif ( $result ) {
			$headline = OriginCertificate::summary( $result );
			$advice   = OriginCertificate::advice( $result );
		} else {
			$headline = __( 'Not checked yet', 'pixelated-origin-lock' );
			$advice   = __( 'Press "Check now" to check the connection between Cloudflare® and this server.', 'pixelated-origin-lock' );
		}

		echo '<div class="pxol-card pxol-connection is-' . esc_attr( $level ) . '">';
		echo '<h2>' . esc_html__( 'Connection from Cloudflare® to this server', 'pixelated-origin-lock' ) . '</h2>';
		echo '<p class="pxol-connection-status"><span class="dashicons dashicons-' . esc_attr( $icons[ $level ] ) . '" aria-hidden="true"></span> <strong>' . esc_html( $headline ) . '</strong></p>';
		// Link the Cloudflare pages named in the "switch to Full (strict)" steps.
		$advice_html = str_replace( esc_html( SslMode::switch_steps() ), SslMode::switch_steps_html(), esc_html( $advice ) );
		echo '<p>' . wp_kses( $advice_html, self::LINK_TAGS ) . '</p>';

		if ( $mode && 'no_permission' === ( $mode['error'] ?? '' ) ) {
			self::ssl_permission_hint( (int) $mode['time'] );
		}

		// The details of both checks, always shown.
		$rows = array();
		if ( $mode ) {
			if ( '' !== (string) ( $mode['value'] ?? '' ) ) {
				$value = SslMode::label( (string) $mode['value'] );
			} elseif ( 'no_permission' === ( $mode['error'] ?? '' ) ) {
				$value = __( 'Not read: the API token does not have the DNS & Zones > Zone Settings > Read permission', 'pixelated-origin-lock' );
			} else {
				/* translators: %s: error from Cloudflare */
				$value = sprintf( __( 'Not read: %s', 'pixelated-origin-lock' ), (string) ( $mode['detail'] ?? '' ) );
			}
			$rows[ __( 'Cloudflare® SSL/TLS mode', 'pixelated-origin-lock' ) ] = $value;
		}
		if ( $result ) {
			$rows[ __( 'Certificate on this server', 'pixelated-origin-lock' ) ] = OriginCertificate::summary( $result );
			if ( ! empty( $result['issuer'] ) && empty( $result['mismatch'] ) ) {
				$rows[ __( 'Issued by', 'pixelated-origin-lock' ) ] = (string) $result['issuer'];
			}
			$tried = array();
			foreach ( (array) ( $result['attempts'] ?? array() ) as $attempt ) {
				/* translators: 1: IP address, 2: certificate names or "no connection" */
				$tried[] = sprintf( __( '%1$s: %2$s', 'pixelated-origin-lock' ), (string) ( $attempt['address'] ?? '' ), (string) ( $attempt['result'] ?? '' ) );
			}
			if ( $tried ) {
				$rows[ __( 'Port 443 answered on', 'pixelated-origin-lock' ) ] = implode( "\n", $tried );
			}
		}
		$time = max( (int) ( $result['time'] ?? 0 ), (int) ( $mode['time'] ?? 0 ) );
		$rows[ __( 'Checked', 'pixelated-origin-lock' ) ] = wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), $time );

		echo '<table class="widefat striped pxol-table"><tbody>';
		foreach ( $rows as $name => $value ) {
			echo '<tr><th>' . esc_html( $name ) . '</th><td>' . nl2br( esc_html( $value ) ) . '</td></tr>';
		}
		echo '</tbody></table>';

		echo '<p class="pxol-links">' . DashboardLinks::html( DashboardLinks::SSL_TLS ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Built from escaped parts.
		$verified = $assess && SslMode::verifies( (string) $mode['value'] );
		if ( ! $verified && $result && empty( $result['mismatch'] ) && ! SslMode::certificate_ready( $result ) ) {
			echo ' ' . DashboardLinks::html( DashboardLinks::ORIGIN_CERTS ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Built from escaped parts.
		}
		echo '</p><p class="description">' . esc_html__( 'Checked again daily and whenever you press "Check now".', 'pixelated-origin-lock' ) . '</p>';
		echo '</div>';
	}

	/**
	 * Hint inside the connection card when the token cannot read the SSL/TLS
	 * mode. "Close" hides it until the next check; "Ignore" hides it for a long time.
	 *
	 * @param int $check_time When the SSL/TLS mode was last checked.
	 */
	public static function ssl_permission_hint( int $check_time ): void {
		if ( Hints::hidden( Hints::SSL_PERMISSION, $check_time ) ) {
			return;
		}
		echo '<div class="notice notice-warning inline pxol-hint">';
		self::form_open( 'pxol_hint', array(), 'pxol-hint-form', 'pxol-hint-' . Hints::SSL_PERMISSION );
		echo '<input type="hidden" name="pxol_hint" value="' . esc_attr( Hints::SSL_PERMISSION ) . '"><input type="hidden" name="pxol_check_time" value="' . esc_attr( (string) $check_time ) . '">';
		echo '<button type="submit" name="pxol_how" value="close" class="notice-dismiss"><span class="screen-reader-text">' . esc_html__( 'Close until the next check', 'pixelated-origin-lock' ) . '</span></button>';
		echo '<p><strong>' . esc_html__( 'The API token cannot read the SSL/TLS mode.', 'pixelated-origin-lock' ) . '</strong> ' . esc_html__( 'Blocking is not affected, but the plugin cannot tell whether Cloudflare® verifies this server\'s certificate. Add the optional DNS & Zones > Zone Settings > Read permission to the token.', 'pixelated-origin-lock' ) . '</p>';
		echo '<p>' . TokenPermissions::link( __( 'How to add the permission', 'pixelated-origin-lock' ) ) . '</p></form>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Built from escaped parts.
		// A form cannot sit inside another, so the buttons follow the hint's
		// form; "Ignore" still submits it through the form attribute.
		echo '<div class="pxol-hint-actions">';
		self::validate_button();
		echo '<button type="submit" form="pxol-hint-' . esc_attr( Hints::SSL_PERMISSION ) . '" name="pxol_how" value="ignore" class="button">' . esc_html__( 'Ignore', 'pixelated-origin-lock' ) . '</button></div>';
		echo '</div>';
	}

	/**
	 * The curl command for the "Confirm it from outside" test.
	 *
	 * -k is needed because a server with a Cloudflare Origin Certificate is
	 * only trusted by Cloudflare: without it curl stops at the certificate
	 * and prints 000. Only the status code is read, so skipping the check is
	 * safe here. --max-time stops a firewall that drops traffic from hanging.
	 *
	 * @param string      $host Site hostname.
	 * @param string|null $ip   Server address, or null for a placeholder.
	 */
	public static function outside_test_command( string $host, ?string $ip ): string {
		$target = null === $ip ? 'ORIGIN_IP' : ( str_contains( $ip, ':' ) ? '[' . $ip . ']' : $ip );
		return sprintf( 'curl -k -s --max-time 10 -o /dev/null -w "%%{http_code}\n" --resolve %1$s:443:%2$s https://%1$s/', $host, $target );
	}

	/**
	 * The "Confirm it from outside" card body.
	 *
	 * @param array<string, mixed>|null $detection Detector results.
	 */
	public static function outside_test( ?array $detection ): void {
		$host   = (string) wp_parse_url( home_url(), PHP_URL_HOST );
		$origin = \Pixelated\OriginLock\Server\ServerIpDetector::public_address( (array) ( $detection['server_ips'] ?? array() ), OriginCertificate::last() );
		if ( $origin ) {
			$why = array(
				'certificate' => __( 'it answers for your site with your site\'s certificate', 'pixelated-origin-lock' ),
				'server'      => __( 'your web server receives requests on it', 'pixelated-origin-lock' ),
				'dns'         => __( 'your domain\'s DNS points straight at it', 'pixelated-origin-lock' ),
				'outgoing'    => __( 'it is your server\'s public outgoing address', 'pixelated-origin-lock' ),
				'self'        => __( 'your server\'s requests to itself come from it', 'pixelated-origin-lock' ),
				'hostname'    => __( 'your server\'s own name points to it', 'pixelated-origin-lock' ),
			);
			echo '<p>' . esc_html(
				sprintf(
					/* translators: 1: IP address, 2: reason */
					__( 'To prove direct access is blocked, run this from any computer (not the server). It connects straight to %1$s, the address the plugin found for your server (%2$s).', 'pixelated-origin-lock' ),
					$origin['ip'],
					$why[ $origin['kind'] ] ?? __( 'found during the checks; press "Check now" to see how', 'pixelated-origin-lock' )
				)
			) . '</p>';
		} else {
			echo '<p>' . esc_html__( 'To prove direct access is blocked, run this from any computer (not the server), replacing ORIGIN_IP with your server\'s public IP address (your host can tell you what it is).', 'pixelated-origin-lock' ) . '</p>';
		}
		self::code_block( self::outside_test_command( $host, $origin['ip'] ?? null ) );
		echo '<p><strong>' . esc_html__( 'Reading the result:', 'pixelated-origin-lock' ) . '</strong></p><ul class="pxol-steps">';
		echo '<li><code>403</code> ' . esc_html__( 'Blocked by this plugin. This is the result you want.', 'pixelated-origin-lock' ) . '</li>';
		echo '<li><code>000</code> ' . esc_html__( 'No answer. Either a firewall in front of the server already drops traffic that is not from Cloudflare® (also fine), or the address is not the one your site is served on. To see which, run the command again with -v in place of -s: "timed out" points to a firewall, "refused" or a certificate for another site means a wrong address.', 'pixelated-origin-lock' ) . '</li>';
		echo '<li><code>200</code>, <code>301</code>, <code>302</code> ' . esc_html__( 'The site answered directly, so direct access is not blocked. Press "Check now" above and fix any problems it lists.', 'pixelated-origin-lock' ) . '</li>';
		echo '</ul><p class="description">' . esc_html__( 'The -k option tells curl not to check the certificate. It is needed when your server uses a Cloudflare® Origin Certificate, which only Cloudflare® trusts, and it is safe here because the command only reads the status code.', 'pixelated-origin-lock' ) . '</p>';
	}

	/**
	 * Server IP checkboxes plus a box for extra addresses.
	 */
	public static function server_ips_field(): void {
		$detection = Detector::last();
		$current   = (array) Settings::get( 'server_ips' );
		$listed    = array();
		echo '<p>' . esc_html__( 'Your server calls itself for scheduled tasks, backups and health checks. Those requests do not go through Cloudflare®, so its own addresses must be allowed. 127.0.0.1 and ::1 are always allowed.', 'pixelated-origin-lock' ) . '</p>';
		echo '<fieldset class="pxol-ips">';
		foreach ( (array) ( $detection['server_ips'] ?? array() ) as $candidate ) {
			$listed[] = $candidate['ip'];
			printf(
				'<label><input type="checkbox" name="pxol[server_ips][]" value="%1$s" %2$s> <code>%1$s</code> <span class="description">%3$s: %4$s</span></label><br>',
				esc_attr( $candidate['ip'] ),
				checked( in_array( $candidate['ip'], $current, true ), true, false ),
				esc_html( $candidate['source'] ),
				esc_html( $candidate['note'] )
			);
		}
		$extra = array_diff( $current, $listed );
		echo '</fieldset><p><label for="pxol-ips-extra">' . esc_html__( 'Other addresses to allow (one per line), for example a separate cron server or uptime monitor (this typically isn\'t needed):', 'pixelated-origin-lock' ) . '</label><br>';
		echo '<textarea id="pxol-ips-extra" name="pxol[server_ips_extra]" rows="3" class="large-text code">' . esc_textarea( implode( "\n", $extra ) ) . '</textarea></p>';
		if ( ! $listed ) {
			echo '<p class="description">' . esc_html__( 'Run the checks to detect addresses automatically.', 'pixelated-origin-lock' ) . '</p>';
		}
	}

	/**
	 * Key setup: manual instructions or API connection.
	 */
	public static function key_section(): void {
		$settings  = Settings::all();
		$current   = (string) $settings['key_source'];
		$recommend = Guide::recommend();
		$options   = array(
			Settings::KEY_SOURCE_API    => array( 'source_api', __( 'Use the automatic key instead', 'pixelated-origin-lock' ) ),
			Settings::KEY_SOURCE_MANUAL => array( 'source_manual', __( 'Manage the key by hand instead', 'pixelated-origin-lock' ) ),
		);

		echo '<h3>' . esc_html__( 'How should the key be managed?', 'pixelated-origin-lock' ) . '</h3>';
		foreach ( $options as $value => $option ) {
			$guide  = Guide::options()[ $option[0] ];
			$in_use = $current === $value;
			echo '<div class="pxol-choice pxol-key-option' . ( $in_use ? ' is-selected' : '' ) . '" id="pxol-key-' . esc_attr( $value ) . '">';
			echo '<h3 class="pxol-key-option-title">' . esc_html( $guide['title'] );
			if ( $in_use ) {
				echo ' <span class="pxol-badge pxol-badge-info">' . esc_html__( 'In use', 'pixelated-origin-lock' ) . '</span>';
			}
			if ( $value === $recommend['key_source'] ) {
				echo ' <span class="pxol-badge pxol-badge-good">' . esc_html__( 'Recommended', 'pixelated-origin-lock' ) . '</span>';
			}
			echo '</h3>';
			if ( $in_use ) {
				echo '<details class="pxol-details"><summary>' . esc_html__( 'About this option', 'pixelated-origin-lock' ) . '</summary>';
				self::explain( $guide );
				echo '</details>';
				self::key_setup();
			} else {
				self::explain( $guide );
				self::form_open( 'pxol_save_settings', array( 'key_source' ), 'pxol-inline' );
				echo '<input type="hidden" name="pxol[key_source]" value="' . esc_attr( $value ) . '">';
				submit_button( $option[1], 'secondary', 'submit', false );
				echo '</form>';
			}
			echo '</div>';
		}
		echo '<p class="pxol-reason">' . esc_html( $recommend['reasons']['key_source'] ) . '</p>';

		self::form_open( 'pxol_save_settings', array( 'header_name' ) );
		self::header_name_field( (string) $settings['header_name'], true );
		echo '</form>';
	}

	/**
	 * The two key management choices with what happens next.
	 *
	 * @param string $current  Selected value, or '' for none.
	 * @param bool   $required Whether a choice is required to submit.
	 */
	public static function key_source_choices( string $current, bool $required ): void {
		$recommend = Guide::recommend();
		self::choice( 'key_source', Settings::KEY_SOURCE_API, $current, 'source_api', Settings::KEY_SOURCE_API === $recommend['key_source'], '', $required );
		echo '<div class="pxol-next-note pxol-next-note-api"><span class="dashicons dashicons-info"></span> ' . esc_html__( 'You will be guided through it: the next step shows exactly how to create a Cloudflare® API token, with each setting to choose. It takes about two minutes, and the plugin then sets up Cloudflare® for you.', 'pixelated-origin-lock' ) . '</div>';
		self::choice( 'key_source', Settings::KEY_SOURCE_MANUAL, $current, 'source_manual', Settings::KEY_SOURCE_MANUAL === $recommend['key_source'], '', $required );
		echo '<div class="pxol-next-note"><span class="dashicons dashicons-info"></span> ' . esc_html__( 'The next step creates your key and shows step-by-step instructions for adding it in the Cloudflare® dashboard.', 'pixelated-origin-lock' ) . '</div>';
		echo '<p class="pxol-reason">' . esc_html( $recommend['reasons']['key_source'] ) . '</p>';
	}

	/**
	 * Header name field, folded away because it rarely needs changing.
	 *
	 * @param string $header      Current header name.
	 * @param bool   $with_button Add its own save button.
	 */
	public static function header_name_field( string $header, bool $with_button = false ): void {
		echo '<details class="pxol-details"><summary>' . esc_html__( 'Advanced: header name', 'pixelated-origin-lock' ) . '</summary>';
		echo '<p><label>' . esc_html__( 'Name of the header Cloudflare® adds', 'pixelated-origin-lock' ) . ' <input type="text" name="pxol[header_name]" value="' . esc_attr( $header ) . '" class="regular-text code"></label></p>';
		echo '<p class="description">' . esc_html__( 'X-Origin-Auth works for almost every site. Change it only if something else already uses that name.', 'pixelated-origin-lock' ) . '</p>';
		if ( $with_button ) {
			submit_button( __( 'Save header name', 'pixelated-origin-lock' ), 'secondary', 'submit', false );
		}
		echo '</details>';
	}

	/**
	 * Setting up the chosen kind of key: API connection or manual instructions.
	 */
	public static function key_setup(): void {
		$settings = Settings::all();
		$keys     = KeyManager::state();
		$header   = (string) $settings['header_name'];
		$active   = KeyManager::active();
		if ( Settings::KEY_SOURCE_API === $settings['key_source'] ) {
			self::api_section( $keys );
		} else {
			self::manual_section( $header, $active, $keys );
		}
	}

	/**
	 * Manual key instructions.
	 *
	 * @param string               $header Header name.
	 * @param string               $active Active key.
	 * @param array<string, mixed> $keys   Key slots.
	 */
	private static function manual_section( string $header, string $active, array $keys ): void {
		echo '<h4>' . esc_html__( 'Your key', 'pixelated-origin-lock' ) . '</h4>';
		if ( '' === $active ) {
			echo '<p>' . esc_html__( 'Create a key first. It is a long random value that only you and Cloudflare® will know.', 'pixelated-origin-lock' ) . '</p>';
			self::button( 'pxol_generate_key', __( 'Create key', 'pixelated-origin-lock' ), 'primary' );
			return;
		}
		echo '<p>' . esc_html__( 'Header name:', 'pixelated-origin-lock' ) . ' ';
		self::copy_field( $header );
		echo '</p><p>' . esc_html__( 'Key:', 'pixelated-origin-lock' ) . ' ';
		self::copy_field( $active, true );
		echo '</p>';
		if ( '' !== $keys['pending'] ) {
			echo '<p class="pxol-badge pxol-badge-warn">' . esc_html__( 'Waiting for Cloudflare® to start sending this key. Once a request with it arrives, it becomes the active key automatically.', 'pixelated-origin-lock' ) . '</p>';
		}

		echo '<h4>' . esc_html__( 'Add the key in Cloudflare®', 'pixelated-origin-lock' ) . '</h4><ol class="pxol-steps">';
		$steps = array(
			array( __( 'Open Transform Rules for this domain in Cloudflare® (log in and pick the domain if asked).', 'pixelated-origin-lock' ), DashboardLinks::TRANSFORM_RULES ),
			__( 'Create a "Request Header Transform Rule" (called "Modify Request Header" in older dashboards).', 'pixelated-origin-lock' ),
			sprintf(
				/* translators: %s: comma-separated hostnames */
				__( 'Name it "Origin Lock". For "If incoming requests match", choose "Custom filter expression": Field "Hostname", Operator "is in", and add each of these hostnames: %s. (Or press "Edit expression" and paste the expression shown below.) Add any other hostname that points to this site. "All incoming requests" also works, but only if nothing else on this domain runs on a different server, because the key would be sent there too.', 'pixelated-origin-lock' ),
				TransformRule::default_hosts() ? implode( ', ', TransformRule::default_hosts() ) : __( 'your domain', 'pixelated-origin-lock' )
			),
			/* translators: %s: header name */
			sprintf( __( 'Under "Then", choose "Set static", header name %s, and paste the key above as the value.', 'pixelated-origin-lock' ), $header ),
			__( 'Press Deploy. Then come back here and press "Check now" (or continue the wizard).', 'pixelated-origin-lock' ),
		);
		self::step_items( $steps );
		echo '</ol>';
		if ( TransformRule::default_hosts() ) {
			echo '<p>' . esc_html__( 'Expression for "Edit expression":', 'pixelated-origin-lock' ) . '</p>';
			self::code_block( TransformRule::expression( TransformRule::default_hosts() ) );
		}
		self::button( 'pxol_generate_key', __( 'Create a new key', 'pixelated-origin-lock' ), 'secondary', array(), true );
	}

	/**
	 * Results of the last connection check, step by step.
	 *
	 * @param bool $with_button Add a "Run the check again" button.
	 */
	public static function diagnosis( bool $with_button = true ): void {
		$diagnosis = Scheduler::state( 'cf_diagnosis' );
		if ( ! is_array( $diagnosis ) || empty( $diagnosis['checks'] ) ) {
			return;
		}
		$icons = array(
			'pass' => array( 'yes-alt', __( 'Passed', 'pixelated-origin-lock' ) ),
			'fail' => array( 'dismiss', __( 'Failed', 'pixelated-origin-lock' ) ),
			'warn' => array( 'warning', __( 'Warning', 'pixelated-origin-lock' ) ),
			'skip' => array( 'minus', __( 'Not checked', 'pixelated-origin-lock' ) ),
		);
		/* translators: %s: date and time */
		echo '<h4>' . esc_html__( 'Connection check', 'pixelated-origin-lock' ) . '</h4><p class="description">' . esc_html( sprintf( __( 'Last run %s.', 'pixelated-origin-lock' ), wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), (int) $diagnosis['time'] ) ) ) . '</p>';
		echo '<table class="widefat striped pxol-diagnosis"><tbody>';
		foreach ( $diagnosis['checks'] as $check ) {
			$icon = $icons[ $check['status'] ] ?? $icons['skip'];
			echo '<tr class="is-' . esc_attr( $check['status'] ) . '"><td><span class="dashicons dashicons-' . esc_attr( $icon[0] ) . '" title="' . esc_attr( $icon[1] ) . '"></span><span class="screen-reader-text">' . esc_html( $icon[1] ) . '</span></td>';
			echo '<th>' . esc_html( $check['label'] ) . '</th><td>' . self::place_links( esc_html( $check['message'] ) ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Escaped, then links added.
			if ( '' !== $check['detail'] ) {
				echo '<br><span class="description">' . esc_html__( 'Cloudflare® said:', 'pixelated-origin-lock' ) . '</span> <code>' . esc_html( $check['detail'] ) . '</code>';
			}
			echo '</td></tr>';
		}
		echo '</tbody></table>';
		if ( $with_button && ApiClient::has_token() ) {
			echo '<p>';
			self::button( 'pxol_cf_test', __( 'Run the check again', 'pixelated-origin-lock' ) );
			echo '</p>';
		}
	}

	/**
	 * Token entry that checks the token, finds the domain and creates the
	 * header rule without leaving the page (see assets/js/admin.js). The
	 * result appears directly above the button.
	 *
	 * @param bool $in_wizard Whether this is the wizard (no reload on success).
	 */
	public static function connect_form( bool $in_wizard ): void {
		$connected = Connector::connected();
		$constant  = ApiClient::token_from_constant();
		$host      = (string) wp_parse_url( home_url(), PHP_URL_HOST );

		echo '<div class="pxol-connect" data-pxol-reload="' . ( $in_wizard ? '0' : '1' ) . '">';
		if ( $connected ) {
			self::connect_success( (string) Settings::get( 'cf_zone_name' ), (array) ( Settings::get( 'cf_rule_hosts' ) ? Settings::get( 'cf_rule_hosts' ) : TransformRule::default_hosts() ), false );
			echo '<details class="pxol-details"><summary>' . esc_html( $constant ? __( 'Connect again', 'pixelated-origin-lock' ) : __( 'Use a different token', 'pixelated-origin-lock' ) ) . '</summary>';
		}

		echo '<div class="pxol-connect-setup">';
		if ( $constant ) {
			echo '<p>' . esc_html__( 'The token is set in wp-config.php (PXOL_CLOUDFLARE_API_TOKEN).', 'pixelated-origin-lock' ) . '</p>';
		} else {
			echo '<p><a class="button button-primary" href="' . esc_url( DashboardLinks::token_template( $host ) ) . '" target="_blank" rel="noopener noreferrer">' . esc_html__( 'Create the token in Cloudflare®', 'pixelated-origin-lock' ) . ' <span class="dashicons dashicons-external" aria-hidden="true"></span></a></p>';
			echo '<ol class="pxol-steps">';
			self::step_items(
				array(
					__( 'The button opens the Cloudflare® token form with the name and permissions already filled in (log in first if asked). The read permissions after the first two (Zone Settings, Analytics, Zone WAF and Zone Security Center Insights) are optional: they let the plugin check the Cloudflare® security settings and show what Cloudflare® blocked.', 'pixelated-origin-lock' ),
					__( 'Under Policies, set the first line to "Include", "Specific zone" and this site\'s domain. If the site also answers on another domain, add it with "Add more".', 'pixelated-origin-lock' ),
					__( 'Optional, but safer: under Client IP address filtering, allow only your server\'s outgoing address.', 'pixelated-origin-lock' ),
					__( 'Press "Continue to summary", then "Create Token", and copy the token. Cloudflare® shows it only once.', 'pixelated-origin-lock' ),
					__( 'Paste it below and press "Verify and connect".', 'pixelated-origin-lock' ),
				)
			);
			echo '</ol>';
			echo '<details class="pxol-details"><summary>' . esc_html__( 'If the permissions are not filled in', 'pixelated-origin-lock' ) . '</summary><ol class="pxol-steps">';
			self::step_items(
				array(
					array( __( 'Open API Tokens in Cloudflare®, choose Create Token, then "Create Custom Token".', 'pixelated-origin-lock' ), DashboardLinks::API_TOKENS ),
					__( 'Under Permissions, tick "Read" for Zone (DNS & Zones) and "Edit" for Transform Rules (Rules & Configuration). Optionally, also tick "Read" for Zone Settings (DNS & Zones), Analytics (Analytics & Logs), Zone WAF and Zone Security Center Insights (App Security), so the plugin can check the Cloudflare® security settings and show what Cloudflare® blocked. The "Search for permission groups..." field finds each one.', 'pixelated-origin-lock' ),
					__( 'Under Policies: "Include", "Specific zone", your domain. Do not give it access to all domains.', 'pixelated-origin-lock' ),
				)
			);
			echo '</ol><p class="description">' . esc_html__( 'Safer still: instead of saving the token here, add define( \'PXOL_CLOUDFLARE_API_TOKEN\', \'your-token\' ); to wp-config.php.', 'pixelated-origin-lock' ) . '</p></details>';
		}
		echo '</div>';

		self::form_open( 'pxol_save_token', array(), 'pxol-connect-form' );
		if ( ! $constant ) {
			echo '<p class="pxol-connect-setup"><label for="pxol-token"><strong>' . esc_html__( 'API token', 'pixelated-origin-lock' ) . '</strong></label><br><input type="password" id="pxol-token" name="pxol_token" class="regular-text code" autocomplete="off" required></p>';
		}
		echo '<p class="description pxol-connect-setup">' . esc_html__( 'The plugin checks the token, finds this domain, then creates a new key and puts it in a header rule in Cloudflare®. If an Origin Lock header rule already exists, its key is replaced.', 'pixelated-origin-lock' ) . '</p>';
		echo '<div class="pxol-connect-result" aria-live="polite"></div>';
		echo '<p class="pxol-connect-actions">';
		submit_button( __( 'Verify and connect', 'pixelated-origin-lock' ), 'primary', 'submit', false );
		echo ' <span class="spinner"></span><span class="pxol-connect-working" hidden>' . esc_html__( 'Checking with Cloudflare®…', 'pixelated-origin-lock' ) . '</span></p></form>';

		if ( $connected ) {
			echo '</details>';
		}
		echo '</div>';
	}

	/**
	 * "Connected" message.
	 *
	 * @param string   $zone  Domain.
	 * @param string[] $hosts Hostnames the rule covers.
	 * @param bool     $fresh Just connected (rather than connected earlier).
	 */
	public static function connect_success( string $zone, array $hosts, bool $fresh = true ): void {
		echo '<div class="notice notice-success inline pxol-connected"><p><span class="dashicons dashicons-yes-alt" aria-hidden="true"></span> <strong>';
		/* translators: %s: domain */
		echo esc_html( sprintf( $fresh ? __( 'Connected to %s.', 'pixelated-origin-lock' ) : __( 'Connected to Cloudflare® for %s.', 'pixelated-origin-lock' ), $zone ) ) . '</strong> ';
		/* translators: %s: hostnames */
		echo esc_html( sprintf( $fresh ? __( 'A new key was created, and Cloudflare® now adds it to requests for %s.', 'pixelated-origin-lock' ) : __( 'Cloudflare® adds the key to requests for %s.', 'pixelated-origin-lock' ), implode( ', ', $hosts ) ) );
		echo '</p></div>';
	}

	/**
	 * API token and rule management on the settings page.
	 *
	 * @param array<string, mixed> $keys Key slots.
	 */
	private static function api_section( array $keys ): void {
		$settings = Settings::all();
		echo '<h4>' . esc_html__( 'Cloudflare® connection', 'pixelated-origin-lock' ) . '</h4>';
		self::connect_form( false );
		if ( ApiClient::has_token() && ! Connector::connected() ) {
			self::diagnosis();
		}

		if ( ! ApiClient::has_token() ) {
			return;
		}

		echo '<h4>' . esc_html__( 'Header rule in Cloudflare®', 'pixelated-origin-lock' ) . '</h4>';
		$hosts = $settings['cf_rule_hosts'] ? $settings['cf_rule_hosts'] : TransformRule::default_hosts();
		echo '<p>' . esc_html__( 'The rule adds the key only for these hostnames, so it is never sent to other servers on the same domain:', 'pixelated-origin-lock' ) . ' <code>' . esc_html( implode( ', ', $hosts ) ) . '</code></p>';
		self::form_open( 'pxol_save_settings', array( 'cf_rule_hosts' ) );
		echo '<details class="pxol-details"><summary>' . esc_html__( 'Change hostnames', 'pixelated-origin-lock' ) . '</summary><p><textarea name="pxol[cf_rule_hosts_extra]" rows="3" class="large-text code">' . esc_textarea( implode( "\n", $hosts ) ) . '</textarea></p>';
		submit_button( __( 'Save hostnames', 'pixelated-origin-lock' ), 'secondary', 'submit', false );
		echo '</details></form>';

		self::button( 'pxol_cf_deploy', '' === $keys['current'] ? __( 'Create key in Cloudflare®', 'pixelated-origin-lock' ) : __( 'Update header rule in Cloudflare®', 'pixelated-origin-lock' ), '' === $keys['current'] ? 'primary' : 'secondary' );
		self::button( 'pxol_cf_test', __( 'Run connection check', 'pixelated-origin-lock' ) );
		if ( '' !== $keys['current'] ) {
			self::button( 'pxol_rotate_now', __( 'Change key now', 'pixelated-origin-lock' ), 'secondary', array(), true );
		}

		self::form_open( 'pxol_save_settings', array( 'rotate_daily', 'rotate_every', 'rotate_unit' ) );
		echo '<p class="pxol-rotate"><label><input type="checkbox" name="pxol[rotate_daily]" value="1" ' . checked( $settings['rotate_daily'], true, false ) . '> ' . esc_html__( 'Change the key automatically', 'pixelated-origin-lock' ) . '</label> ';
		echo '<label for="pxol-rotate-every">' . esc_html__( 'every', 'pixelated-origin-lock' ) . '</label> ';
		printf(
			'<input type="number" id="pxol-rotate-every" name="pxol[rotate_every]" value="%1$d" min="1" max="2160" step="1" required class="small-text" aria-describedby="pxol-rotate-help"> ',
			(int) $settings['rotate_every']
		);
		echo '<label class="screen-reader-text" for="pxol-rotate-unit">' . esc_html__( 'Unit', 'pixelated-origin-lock' ) . '</label>';
		echo '<select id="pxol-rotate-unit" name="pxol[rotate_unit]">';
		$units = array(
			Settings::UNIT_HOURS => __( 'hours', 'pixelated-origin-lock' ),
			Settings::UNIT_DAYS  => __( 'days', 'pixelated-origin-lock' ),
			Settings::UNIT_WEEKS => __( 'weeks', 'pixelated-origin-lock' ),
		);
		foreach ( $units as $value => $label ) {
			echo '<option value="' . esc_attr( $value ) . '" ' . selected( $settings['rotate_unit'], $value, false ) . '>' . esc_html( $label ) . '</option>';
		}
		echo '</select> ';
		submit_button( __( 'Save', 'pixelated-origin-lock' ), 'secondary small', 'submit', false );
		echo '</p><p class="description" id="pxol-rotate-help">' . esc_html__( 'Recommended: every 1 day. Anything from 1 hour to 90 days. Each change updates the header rule in Cloudflare® and rewrites the .htaccess rules; the old key is still accepted for an hour, so visitors are never blocked during a change.', 'pixelated-origin-lock' ) . '</p>';
		echo '</form>';
		if ( $keys['rotated_at'] ) {
			/* translators: %s: date and time */
			echo '<p class="description">' . esc_html( sprintf( __( 'Key last changed: %s', 'pixelated-origin-lock' ), wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), (int) $keys['rotated_at'] ) ) ) . '</p>';
		}
		if ( Connector::connected() ) {
			self::diagnosis( false );
		}
		if ( ! ApiClient::token_from_constant() ) {
			echo '<p>';
			self::button( 'pxol_forget_token', __( 'Delete the saved token', 'pixelated-origin-lock' ), 'link-delete', array(), true );
			echo '</p>';
		}
	}

	/**
	 * IP list status and controls.
	 */
	public static function ip_section(): void {
		$ranges = IpRanges::current();
		$source = 'bundled' === $ranges['source'] ? __( 'built into the plugin', 'pixelated-origin-lock' ) : __( 'downloaded from Cloudflare®', 'pixelated-origin-lock' );
		/* translators: 1: number of ranges, 2: source, 3: date */
		echo '<p>' . esc_html( sprintf( __( 'Using %1$d Cloudflare® ranges, %2$s (%3$s).', 'pixelated-origin-lock' ), count( $ranges['v4'] ) + count( $ranges['v6'] ), $source, $ranges['date'] ) ) . '</p>';
		echo '<p class="description">' . esc_html__( 'Cloudflare® rarely changes this list. The plugin ships with a copy, checks for changes weekly, and only uses a downloaded list after it passes safety checks. Large changes wait for your approval.', 'pixelated-origin-lock' ) . '</p>';
		self::button( 'pxol_refresh_ips', __( 'Refresh now', 'pixelated-origin-lock' ) );
		if ( ! empty( $ranges['pending'] ) ) {
			self::button( 'pxol_accept_ips', __( 'Accept new IP list', 'pixelated-origin-lock' ), 'primary', array(), true );
		}
		self::form_open( 'pxol_save_settings', array( 'ip_auto_refresh' ) );
		echo '<p><label><input type="checkbox" name="pxol[ip_auto_refresh]" value="1" ' . checked( Settings::get( 'ip_auto_refresh' ), true, false ) . '> ' . esc_html__( 'Check for changes weekly', 'pixelated-origin-lock' ) . '</label> ';
		submit_button( __( 'Save', 'pixelated-origin-lock' ), 'secondary small', 'submit', false );
		echo '</p></form>';
		echo '<details class="pxol-details"><summary>' . esc_html__( 'Show ranges', 'pixelated-origin-lock' ) . '</summary><pre class="pxol-pre">' . esc_html( implode( "\n", array_merge( $ranges['v4'], $ranges['v6'] ) ) ) . '</pre></details>';
	}

	/**
	 * Yes/No/Unknown label.
	 *
	 * @param bool|null $value Value.
	 */
	public static function yes_no( $value ): string {
		if ( null === $value ) {
			return __( 'Unknown', 'pixelated-origin-lock' );
		}
		return $value ? __( 'Yes', 'pixelated-origin-lock' ) : __( 'No', 'pixelated-origin-lock' );
	}

	/**
	 * Describe .htaccess status.
	 *
	 * @param array<string, mixed> $status Status.
	 */
	public static function htaccess_label( array $status ): string {
		if ( empty( $status['supported'] ) ) {
			return __( 'Not used by this server', 'pixelated-origin-lock' );
		}
		if ( empty( $status['exists'] ) ) {
			return $status['writable'] ? __( 'Missing, can be created', 'pixelated-origin-lock' ) : __( 'Missing, cannot be created', 'pixelated-origin-lock' );
		}
		if ( $status['writable'] ) {
			return __( 'Writable', 'pixelated-origin-lock' );
		}
		return false === $status['owned_by_php']
			? __( 'Not writable (owned by another user)', 'pixelated-origin-lock' )
			: __( 'Read-only, the plugin will make it writable temporarily', 'pixelated-origin-lock' );
	}
}
