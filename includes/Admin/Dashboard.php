<?php
/**
 * The Origin Lock dashboard: its tabs, and the parts several tabs share.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock\Admin;

use Pixelated\OriginLock\Access;
use Pixelated\OriginLock\Cloudflare\Activity;
use Pixelated\OriginLock\Cloudflare\Connector;
use Pixelated\OriginLock\Cloudflare\DashboardLinks;
use Pixelated\OriginLock\Cloudflare\EventFilter;
use Pixelated\OriginLock\Cloudflare\SecurityChecks;
use Pixelated\OriginLock\Errors\ErrorCatalog;

defined( 'ABSPATH' ) || exit;

/**
 * Tabs are page loads (?page=pxol&tab=trends), like the ones on Settings,
 * each with its own file in views/. Administrators who do not manage the
 * plugin get Activity and Trends only, on their own page (pxol-activity).
 * Overview reads the stored snapshot and never asks Cloudflare.
 */
final class Dashboard {

	public const OVERVIEW = 'overview';
	public const ACTIVITY = 'activity';
	public const TRENDS   = 'trends';
	public const CHECKS   = 'checks';
	public const HELP     = 'help';

	/**
	 * The current user's tabs.
	 *
	 * @return array<string, string> Tab => label.
	 */
	public static function tabs(): array {
		$tabs = array(
			self::OVERVIEW => __( 'Overview', 'pixelated-origin-lock' ),
			self::ACTIVITY => __( 'Activity', 'pixelated-origin-lock' ),
			self::TRENDS   => __( 'Trends', 'pixelated-origin-lock' ),
			self::CHECKS   => __( 'Checks', 'pixelated-origin-lock' ),
			self::HELP     => __( 'Help', 'pixelated-origin-lock' ),
		);
		return Access::current_user_can() ? $tabs : array_intersect_key( $tabs, array_flip( array( self::ACTIVITY, self::TRENDS ) ) );
	}

	/**
	 * The open tab: the first one unless the address names another.
	 */
	public static function tab(): string {
		$tab = isset( $_GET['tab'] ) ? sanitize_key( wp_unslash( $_GET['tab'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Navigation only.
		return isset( self::tabs()[ $tab ] ) ? $tab : (string) array_key_first( self::tabs() );
	}

	/**
	 * Address of a tab, on the page the current user has.
	 *
	 * @param string               $tab  Tab.
	 * @param array<string, mixed> $args More parameters; encoded here, as paths hold anything.
	 */
	public static function url( string $tab, array $args = array() ): string {
		$url = Admin::url( Access::current_user_can() ? Admin::PAGE_DASHBOARD : Admin::PAGE_ACTIVITY, self::OVERVIEW === $tab ? array() : array( 'tab' => $tab ) );
		return $url . ( $args ? '&' . http_build_query( $args, '', '&', PHP_QUERY_RFC3986 ) : '' );
	}

	/**
	 * The page Cloudflare activity had until 0.9.5: send bookmarks and links
	 * to the Activity tab, with what they asked for.
	 */
	public static function redirect_activity(): void {
		// phpcs:disable WordPress.Security.NonceVerification.Recommended, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Read-only parameters, cleaned here or by EventFilter.
		$args = EventFilter::from_query()->params();
		if ( isset( $_GET['ray'] ) ) {
			$args['ray'] = sanitize_text_field( wp_unslash( $_GET['ray'] ) );
		}
		if ( isset( $_GET['latest'] ) ) {
			$args['latest'] = absint( $_GET['latest'] );
		}
		// phpcs:enable
		wp_safe_redirect( self::url( self::ACTIVITY, $args ) );
		exit;
	}

	/**
	 * Print the tabs. Overview carries the number of messages at its top
	 * (as in the menu), Checks the number of checks that need a look.
	 */
	public static function nav(): void {
		$open   = self::tab();
		$counts = array(
			self::OVERVIEW => Access::current_user_can() ? Admin::attention_count() : 0,
			self::CHECKS   => count( self::checks_to_look_at() ),
		);
		echo '<nav class="nav-tab-wrapper pxol-tabs" aria-label="' . esc_attr__( 'Dashboard sections', 'pixelated-origin-lock' ) . '">';
		foreach ( self::tabs() as $tab => $label ) {
			echo '<a href="' . esc_url( self::url( $tab ) ) . '" class="nav-tab' . ( $tab === $open ? ' nav-tab-active" aria-current="page"' : '"' ) . '>' . esc_html( $label );
			$count = $counts[ $tab ] ?? 0;
			if ( $count ) {
				echo ' <span class="pxol-count" aria-hidden="true">' . esc_html( number_format_i18n( $count ) ) . '</span><span class="screen-reader-text">, ';
				/* translators: %s: number of messages or checks */
				echo esc_html( sprintf( _n( '%s needs a look', '%s need a look', $count, 'pixelated-origin-lock' ), number_format_i18n( $count ) ) ) . '</span>';
			}
			echo '</a>';
		}
		echo '</nav>';
	}

	/**
	 * Security checks that need a look and are not hidden.
	 *
	 * @return array<int, array<string, mixed>>
	 */
	public static function checks_to_look_at(): array {
		$last = Access::current_user_can() && Connector::connected() ? SecurityChecks::last() : null;
		if ( ! $last || ! empty( $last['error'] ) ) {
			return array();
		}
		return array_values( array_filter( SecurityChecks::checks( $last ), static fn( $check ) => SecurityChecks::LOOK === $check['status'] && ! $check['hidden'] ) );
	}

	/**
	 * Print why there is nothing from Cloudflare to show, when that is so:
	 * not connected, or the token may not read it. Otherwise the last
	 * refresh's error, if any, above the numbers it left standing.
	 *
	 * @param array<string, mixed>|null $snapshot Activity snapshot.
	 * @return bool Whether there is anything from Cloudflare to show.
	 */
	public static function available( ?array $snapshot ): bool {
		$manager = Access::current_user_can();
		if ( ! Activity::available() ) {
			if ( $manager ) {
				echo '<div class="pxol-card pxol-wide"><p>' . esc_html__( 'This tab shows what Cloudflare® blocked on your site, and why. It reads the Cloudflare® analytics with the plugin\'s API token, so it needs the plugin connected to Cloudflare® (the automatic key, under Settings).', 'pixelated-origin-lock' ) . '</p>';
				echo '<p><a class="button button-primary" href="' . esc_url( Admin::url( Admin::PAGE_SETTINGS, array( 'tab' => 'key' ) ) ) . '">' . esc_html__( 'Connect to Cloudflare®', 'pixelated-origin-lock' ) . '</a></p></div>';
			} else {
				echo '<div class="pxol-card pxol-wide"><p>' . esc_html__( 'Cloudflare® activity is not available, because Origin Lock is not connected to Cloudflare®.', 'pixelated-origin-lock' ) . '</p></div>';
			}
			return false;
		}
		$error  = (string) ( $snapshot['error'] ?? '' );
		$detail = (string) ( $snapshot['detail'] ?? '' );
		if ( 'no_permission' === $error ) {
			if ( $manager ) {
				View::error_entry( ErrorCatalog::get( 'cf_analytics_permission', array( 'detail' => $detail ) ) );
				echo '<p>';
				View::button( 'pxol_refresh_activity', __( 'Refresh now', 'pixelated-origin-lock' ) );
				echo '</p>';
			} else {
				echo '<div class="pxol-card pxol-wide"><p>' . esc_html__( 'Cloudflare® activity is not available, because the Cloudflare® connection is not allowed to read it.', 'pixelated-origin-lock' ) . '</p></div>';
			}
			return false;
		}
		if ( '' !== $error ) {
			echo '<div class="notice notice-warning inline"><p>';
			echo esc_html(
				! empty( $snapshot['day'] )
					/* translators: %s: time since, e.g. "5 mins ago" */
					? sprintf( __( 'Cloudflare® could not be asked just now, so these numbers are from %s. The plugin tries again in a few minutes.', 'pixelated-origin-lock' ), self::ago( (int) $snapshot['fetched'] ) )
					: __( 'Cloudflare® could not be asked just now. The plugin tries again in a few minutes.', 'pixelated-origin-lock' )
			);
			echo '</p><p class="pxol-small">' . esc_html( $detail ) . '</p></div>';
		}
		return true;
	}

	/**
	 * "5 mins ago".
	 *
	 * @param int $time Time.
	 */
	public static function ago( int $time ): string {
		/* translators: %s: time since, e.g. "5 mins" */
		return sprintf( __( '%s ago', 'pixelated-origin-lock' ), human_time_diff( $time ) );
	}

	/**
	 * When Cloudflare was last read, as a sentence, or ''.
	 *
	 * @param array<string, mixed> $snapshot Activity snapshot.
	 */
	public static function updated_text( array $snapshot ): string {
		/* translators: %s: time since */
		return empty( $snapshot['fetched'] ) ? '' : sprintf( __( 'Updated %s.', 'pixelated-origin-lock' ), self::ago( (int) $snapshot['fetched'] ) );
	}

	/**
	 * Print the week's totals, each against the 7 days before.
	 *
	 * @param array<string, mixed>|null $snapshot Activity snapshot; what is not known says so.
	 */
	public static function tiles( ?array $snapshot ): void {
		$week   = is_array( $snapshot['week'] ?? null ) ? $snapshot['week'] : null;
		$day    = is_array( $snapshot['day'] ?? null ) ? $snapshot['day'] : null;
		$before = $week ? Activity::week_before( $snapshot ) : array();
		$tiles  = array(
			'blocked'    => __( 'Blocked by Cloudflare®, last 7 days', 'pixelated-origin-lock' ),
			'challenged' => __( 'Challenged by Cloudflare®, last 7 days', 'pixelated-origin-lock' ),
		);
		echo '<div class="pxol-stats pxol-thirds">';
		foreach ( $tiles as $name => $label ) {
			echo '<div class="pxol-card pxol-stat"><span>' . esc_html( $label ) . '</span>';
			if ( $week ) {
				echo '<strong>' . esc_html( number_format_i18n( (int) $week[ $name ] ) ) . '</strong>';
				echo '<span>' . esc_html( self::compared( (int) $week[ $name ], $before[ $name ] ) ) . '</span>';
				/* translators: %s: number of requests */
				echo $day ? '<span>' . esc_html( sprintf( __( '%s in the last 24 hours', 'pixelated-origin-lock' ), number_format_i18n( (int) $day[ $name ] ) ) ) . '</span>' : '';
			} else {
				echo '<strong class="pxol-unknown">' . esc_html__( 'Not available', 'pixelated-origin-lock' ) . '</strong>';
			}
			echo '</div>';
		}
		echo '<div class="pxol-card pxol-stat"><span>' . esc_html__( 'Share of all requests stopped, last 7 days', 'pixelated-origin-lock' ) . '</span>';
		if ( $week && (int) $week['total'] > 0 ) {
			$stopped = (int) $week['blocked'] + (int) $week['challenged'];
			$share   = 100 * $stopped / (int) $week['total'];
			echo '<strong>' . esc_html( ( $stopped && $share < 0.1 ? '<0.1' : number_format_i18n( $share, $share < 10 && $stopped ? 1 : 0 ) ) . '%' ) . '</strong>';
			/* translators: 1: number of requests stopped, 2: number of requests */
			echo '<span>' . esc_html( sprintf( __( '%1$s of %2$s requests', 'pixelated-origin-lock' ), number_format_i18n( $stopped ), number_format_i18n( (int) $week['total'] ) ) ) . '</span>';
		} else {
			echo '<strong class="pxol-unknown">' . esc_html__( 'Not available', 'pixelated-origin-lock' ) . '</strong>';
		}
		echo '</div></div>';
	}

	/**
	 * How a number compares with the one for the 7 days before.
	 *
	 * @param int      $now    This week.
	 * @param int|null $before The week before, or null when not known.
	 */
	public static function compared( int $now, ?int $before ): string {
		if ( null === $before ) {
			return __( 'Compared with the 7 days before once the plugin has counted for long enough', 'pixelated-origin-lock' );
		}
		$was = number_format_i18n( $before );
		if ( $now === $before ) {
			/* translators: %s: number of requests */
			return sprintf( __( 'The same as the 7 days before (%s)', 'pixelated-origin-lock' ), $was );
		}
		if ( $before < 1 ) {
			return __( 'None in the 7 days before', 'pixelated-origin-lock' );
		}
		$change = number_format_i18n( max( 1, round( 100 * abs( $now - $before ) / $before ) ) );
		return $now > $before
			/* translators: 1: percentage, 2: number of requests */
			? sprintf( __( '▲ %1$s%% more than the 7 days before (%2$s)', 'pixelated-origin-lock' ), $change, $was )
			/* translators: 1: percentage, 2: number of requests */
			: sprintf( __( '▼ %1$s%% fewer than the 7 days before (%2$s)', 'pixelated-origin-lock' ), $change, $was );
	}

	/**
	 * Print the 14-day chart in a card: blocked, challenged and bypassed.
	 *
	 * @param string $more HTML for beside the heading (escaped).
	 */
	public static function days_chart( string $more = '' ): void {
		echo '<div class="pxol-card pxol-wide pxol-chart-card"><div class="pxol-scroll-head"><h2 id="pxol-chart-title">' . esc_html__( 'Blocked and challenged, last 14 days', 'pixelated-origin-lock' ) . '</h2>' . $more . '</div>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Escaped by the caller.
		BlocksChart::render( BlocksChart::series( true ), 'pxol-chart-title' );
		echo '</div>';
	}

	/**
	 * Print what the numbers are based on and how old they are, with
	 * "Refresh now" and a link to Security Events for those who manage it.
	 *
	 * @param array<string, mixed> $snapshot Activity snapshot.
	 * @param array<string, mixed> $summary  Activity::summary().
	 * @param bool                 $refresh  Whether to offer "Refresh now" here.
	 */
	public static function updated( array $snapshot, array $summary, bool $refresh = true ): void {
		$text = '';
		if ( $summary['sampled'] ) {
			$text = $summary['weight'] > $summary['sampled']
				/* translators: %d: number of events */
				? sprintf( __( 'Shares and lists are estimated from %d sampled Cloudflare® Security Events; counts by day and hour are exact.', 'pixelated-origin-lock' ), $summary['sampled'] )
				/* translators: %d: number of events */
				: sprintf( __( 'Shares and lists are based on %d Cloudflare® Security Events; counts by day and hour are exact.', 'pixelated-origin-lock' ), $summary['sampled'] );
			$text .= ' ';
		}
		echo '<p class="description">' . esc_html( $text ) . '<span class="pxol-updated">' . esc_html( self::updated_text( $snapshot ) ) . '</span></p>';
		if ( Access::current_user_can() ) {
			echo '<div class="pxol-action-row">';
			if ( $refresh ) {
				View::button( 'pxol_refresh_activity', __( 'Refresh now', 'pixelated-origin-lock' ) );
			}
			echo DashboardLinks::html( DashboardLinks::SECURITY_EVENTS, __( 'Security Events in Cloudflare®', 'pixelated-origin-lock' ) ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Escaped in html().
			echo '</div>';
		}
	}
}
