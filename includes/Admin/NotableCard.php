<?php
/**
 * "Notable events" on the Activity tab.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock\Admin;

use Pixelated\OriginLock\Access;
use Pixelated\OriginLock\Cloudflare\Activity;
use Pixelated\OriginLock\Cloudflare\BlockExplainer;
use Pixelated\OriginLock\Cloudflare\DashboardLinks;
use Pixelated\OriginLock\Cloudflare\EventFilter;
use Pixelated\OriginLock\Cloudflare\LiveRule;
use Pixelated\OriginLock\Cloudflare\NotableEvents;
use Pixelated\OriginLock\Cloudflare\RuleContext;
use Pixelated\OriginLock\Errors\ErrorCatalog;
use Pixelated\OriginLock\Errors\OriginLockException;

defined( 'ABSPATH' ) || exit;

/**
 * One foldable row per event: why it was stopped, who it may have been,
 * what to check and how to fix it. Managers can hide a row, and see the
 * account's own rule read live from Cloudflare (admin.js asks for it when
 * the row is opened; without JavaScript a link reloads the page with it).
 */
final class NotableCard {

	/**
	 * Address parameter: the event whose rule to read (no JavaScript).
	 */
	public const RULE_PARAM = 'pxol_rule';

	/**
	 * Rows shown before the rest are folded away.
	 */
	private const SHOWN = 8;

	/**
	 * Print the card.
	 *
	 * @param string $rule_for Event whose rule to read now, or ''.
	 */
	public static function render( string $rule_for = '' ): void {
		$events  = NotableEvents::all();
		$shown   = array_values( array_filter( $events, static fn( $e ) => ! $e['hidden'] ) );
		$hidden  = array_values( array_filter( $events, static fn( $e ) => $e['hidden'] ) );
		$manager = Access::current_user_can();

		echo '<div class="pxol-card pxol-wide pxol-notable" id="pxol-notable" data-pxol-nonce="' . esc_attr( wp_create_nonce( 'pxol_event_rule' ) ) . '">';
		echo '<h2>' . esc_html__( 'Notable events', 'pixelated-origin-lock' );
		if ( $shown ) {
			echo ' <span class="pxol-badge pxol-badge-warn">' . esc_html( number_format_i18n( count( $shown ) ) ) . '</span>';
		}
		echo '</h2>';
		echo '<p class="description">' . esc_html__( 'Most stopped requests are automated attacks and need nothing from you. These stand out from the last 7 days because they could be a real person, or a service your site uses, stopped by mistake. Open one to see why and what to do.', 'pixelated-origin-lock' ) . '</p>';
		if ( ! $shown ) {
			echo '<p>' . esc_html( self::nothing( (bool) $hidden ) ) . '</p>';
		}
		foreach ( array_slice( $shown, 0, self::SHOWN ) as $event ) {
			self::event( $event, $manager, $rule_for );
		}
		$more = array_slice( $shown, self::SHOWN );
		if ( $more ) {
			/* translators: %d: number of events */
			echo '<details class="pxol-details"' . ( in_array( $rule_for, array_column( $more, 'id' ), true ) ? ' open' : '' ) . '><summary>' . esc_html( sprintf( _n( '%d more', '%d more', count( $more ), 'pixelated-origin-lock' ), count( $more ) ) ) . '</summary>';
			foreach ( $more as $event ) {
				self::event( $event, $manager, $rule_for );
			}
			echo '</details>';
		}
		if ( $hidden && $manager ) {
			/* translators: %d: number of hidden events */
			echo '<details class="pxol-details" data-pxol-hidden><summary>' . esc_html( sprintf( _n( 'Hidden events (%d)', 'Hidden events (%d)', count( $hidden ), 'pixelated-origin-lock' ), count( $hidden ) ) ) . '</summary>';
			foreach ( $hidden as $event ) {
				self::event( $event, $manager, $rule_for );
			}
			echo '</details>';
		}
		echo '</div>';
	}

	/**
	 * What to say when no event is shown.
	 *
	 * @param bool $hidden Whether some are hidden.
	 */
	private static function nothing( bool $hidden ): string {
		if ( $hidden ) {
			return __( 'Nothing else stands out.', 'pixelated-origin-lock' );
		}
		$events = (array) ( Activity::last()['events'] ?? array() );
		if ( $events && ! array_filter( array_column( $events, 'agent' ) ) ) {
			return __( 'Cloudflare® does not supply the browser and network of a request for this domain, so the plugin cannot tell which ones may have been a person.', 'pixelated-origin-lock' );
		}
		return __( 'Nothing stands out.', 'pixelated-origin-lock' );
	}

	/**
	 * A verdict in words.
	 *
	 * @param array<string, mixed> $item Item from NotableEvents::all().
	 */
	public static function verdict_label( array $item ): string {
		switch ( $item['verdict'] ) {
			case NotableEvents::SERVICE:
				/* translators: %s: name of a service, e.g. Jetpack */
				return sprintf( __( 'Says it is %s', 'pixelated-origin-lock' ), $item['service'] );
			case NotableEvents::PROBABLY:
				return __( 'Probably a person', 'pixelated-origin-lock' );
			default:
				return __( 'Possibly a person', 'pixelated-origin-lock' );
		}
	}

	/**
	 * An event's title: the part of the site and what happened.
	 *
	 * @param array<string, mixed> $event Stored event.
	 */
	public static function title( array $event ): string {
		$part  = BlockExplainer::part( (string) $event['path'] );
		$place = 'page' === $part ? (string) $event['path'] : BlockExplainer::part_label( $part );
		/* translators: 1: part of the site or path, 2: what happened, e.g. "Blocked" */
		return sprintf( __( '%1$s: %2$s', 'pixelated-origin-lock' ), mb_strlen( $place ) > 60 ? mb_substr( $place, 0, 59 ) . '…' : $place, BlockExplainer::action_text( (string) $event['action'] ) );
	}

	/**
	 * The signs of a person, in words.
	 *
	 * @return array<string, array{0: string, 1: string, 2: string}> Sign => when it is there, when it is not, when it is not known.
	 */
	public static function signs(): array {
		return array(
			'known'   => array(
				__( 'Someone with an account here signed in from the same IP address', 'pixelated-origin-lock' ),
				'',
				'',
			),
			'passed'  => array(
				__( 'A visitor like this one passed a challenge soon after', 'pixelated-origin-lock' ),
				__( 'No challenge was passed soon after', 'pixelated-origin-lock' ),
				'',
			),
			'browser' => array(
				__( 'Uses an up-to-date web browser', 'pixelated-origin-lock' ),
				__( 'Does not use a normal web browser', 'pixelated-origin-lock' ),
				__( 'Browser not known', 'pixelated-origin-lock' ),
			),
			'network' => array(
				__( 'Does not come from a known hosting company, so probably a home, office or mobile network', 'pixelated-origin-lock' ),
				__( 'Comes from a hosting company, where scripts run', 'pixelated-origin-lock' ),
				__( 'Network not known', 'pixelated-origin-lock' ),
			),
			'country' => array(
				__( 'Comes from a country your administrators or editors sign in from', 'pixelated-origin-lock' ),
				__( 'Not from a country your administrators or editors sign in from', 'pixelated-origin-lock' ),
				__( 'No logins recorded yet to compare the country with', 'pixelated-origin-lock' ),
			),
			'few'     => array(
				__( 'Only a few requests', 'pixelated-origin-lock' ),
				__( 'Many requests, as scripts send', 'pixelated-origin-lock' ),
				'',
			),
		);
	}

	/**
	 * What to check about an event.
	 *
	 * @param array<string, mixed> $item Item from NotableEvents::all().
	 * @return string[]
	 */
	public static function checks( array $item ): array {
		$out = array();
		if ( NotableEvents::SERVICE === $item['verdict'] ) {
			/* translators: %s: name of a service, e.g. Jetpack */
			$out[] = sprintf( __( 'If you use %s, check whether it reports a problem reaching this site. If you do not, this was not for you: hide it.', 'pixelated-origin-lock' ), $item['service'] );
			$out[] = $item['ips']
				/* translators: %s: name of a service, e.g. Jetpack */
				? sprintf( __( 'Any script can use this name. Before you allow it, check that the IP address is one %s publishes.', 'pixelated-origin-lock' ), $item['service'] )
				/* translators: %s: name of a service, e.g. Jetpack */
				: sprintf( __( 'Any script can use this name. Before you allow it, open the event in Cloudflare® and check that its IP address is one %s publishes.', 'pixelated-origin-lock' ), $item['service'] );
			return $out;
		}
		if ( $item['signs']['passed'] ) {
			$out[] = __( 'The challenge was passed, so this visitor probably got through and nothing may need fixing.', 'pixelated-origin-lock' );
		}
		$out[] = 'page' === BlockExplainer::part( (string) $item['event']['path'] )
			? __( 'Has anyone told you they could not open this page? If not, there may be nothing to fix.', 'pixelated-origin-lock' )
			/* translators: %s: date and time */
			: sprintf( __( 'Ask the people who work on this site whether one of them was stopped around %s.', 'pixelated-origin-lock' ), (string) wp_date( 'D j M, H:i', $item['last'] ) );
		$out[] = $item['ips']
			? __( 'Compare the IP address with that of the person you have in mind.', 'pixelated-origin-lock' )
			: __( 'Open the event in Cloudflare® to see its IP address, and compare it with the address of the person you have in mind.', 'pixelated-origin-lock' );
		return $out;
	}

	/**
	 * Print one event.
	 *
	 * @param array<string, mixed> $item     Item from NotableEvents::all().
	 * @param bool                 $manager  Whether the current user manages the plugin.
	 * @param string               $rule_for Event whose rule to read now, or ''.
	 */
	private static function event( array $item, bool $manager, string $rule_for ): void {
		$event   = $item['event'];
		$id      = $item['id'];
		$explain = Activity::explain(
			array(
				'found' => true,
				'event' => $event,
			)
		);
		$network = (string) ( $event['network'] ?? '' );
		$meta    = array_filter(
			array(
				Activity::country_name( (string) $event['country'] ),
				/* translators: %s: number of requests */
				$item['count'] > 1 ? sprintf( _n( '%s request', '%s requests', $item['count'], 'pixelated-origin-lock' ), number_format_i18n( $item['count'] ) ) : '',
				Dashboard::ago( $item['last'] ),
			)
		);

		echo '<details class="pxol-event" id="pxol-event-' . esc_attr( $id ) . '" data-pxol-event="' . esc_attr( $id ) . '"' . ( $id === $rule_for ? ' open' : '' ) . '><summary>';
		echo '<span class="pxol-badge ' . ( NotableEvents::MAYBE === $item['verdict'] ? 'pxol-badge-off' : 'pxol-badge-warn' ) . '">' . esc_html( self::verdict_label( $item ) ) . '</span>';
		echo '<strong>' . esc_html( self::title( $event ) ) . '</strong><span class="pxol-event-meta">' . esc_html( implode( ' · ', $meta ) ) . '</span></summary><div class="pxol-event-body">';

		echo '<div><section><h3>' . esc_html__( 'Why', 'pixelated-origin-lock' ) . '</h3><p>' . esc_html( $explain['headline'] ) . '</p>';
		if ( '' !== $explain['rule'] ) {
			/* translators: %s: rule name */
			echo '<p>' . esc_html( sprintf( __( 'Rule: %s', 'pixelated-origin-lock' ), $explain['rule'] ) ) . '</p>';
		}
		$context = RuleContext::of( Activity::rule_name( $event ), (string) $event['source'] )['text'];
		echo '' !== $context ? '<p>' . esc_html( $context ) . '</p>' : '';
		if ( $manager && LiveRule::readable( (string) $event['source'], (string) ( $event['rule_id'] ?? '' ) ) ) {
			echo '<div class="pxol-live-rule" aria-live="polite">';
			if ( $id === $rule_for ) {
				self::rule( $event );
			} else {
				echo '<a href="' . esc_url( Dashboard::url( Dashboard::ACTIVITY, array( self::RULE_PARAM => $id ) ) . '#pxol-event-' . $id ) . '">' . esc_html__( 'Show this rule as it is in Cloudflare® now', 'pixelated-origin-lock' ) . '</a>';
			}
			echo '</div>';
		}
		echo '</section>';

		echo '<section><h3>' . esc_html__( 'Who', 'pixelated-origin-lock' ) . ' ' . View::help_popover( 'pxol-who-' . $id, __( 'Only a guess. Cloudflare® gives its own bot score to Enterprise accounts only, so Origin Lock looks for simple signs of a person in what Cloudflare® lists: a challenge passed soon after, an up-to-date browser, a network that is not a hosting company, a country your administrators and editors sign in from (from the login record), and only a few requests. A browser name can be faked, so this never says more than "probably".', 'pixelated-origin-lock' ) ) . '</h3>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Escaped in help_popover().
		echo '<p>' . esc_html( self::verdict_label( $item ) . '.' );
		/* translators: %s: name of an internet provider */
		echo '' !== $network ? '<br>' . esc_html( sprintf( __( 'Network: %s', 'pixelated-origin-lock' ), $network ) ) : '';
		if ( $item['ips'] ) {
			$links = array();
			foreach ( array_slice( $item['ips'], 0, 5 ) as $ip ) {
				$links[] = '<a href="' . esc_url( LatestTable::url( new EventFilter( array( 'ip' => $ip ) ) ) ) . '">' . esc_html( $ip ) . '</a>';
			}
			$more = count( $item['ips'] ) - count( $links );
			/* translators: %s: one or more IP addresses */
			echo '<br>' . sprintf( esc_html( _n( 'IP address: %s', 'IP addresses: %s', count( $item['ips'] ), 'pixelated-origin-lock' ) ), implode( ', ', $links ) ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Links escaped above.
			/* translators: %d: number of IP addresses */
			echo $more > 0 ? ' ' . esc_html( sprintf( _n( 'and %d more', 'and %d more', $more, 'pixelated-origin-lock' ), $more ) ) : '';
		}
		echo '</p><ul class="pxol-signs">';
		foreach ( self::signs() as $name => $texts ) {
			$sign = $item['signs'][ $name ];
			if ( in_array( $name, array( 'known', 'passed' ), true ) && ! $sign ) {
				continue; // Most people never see a challenge or have an account: this says nothing.
			}
			$icon = null === $sign ? 'minus' : ( $sign ? 'yes' : 'no-alt' );
			echo '<li class="is-' . esc_attr( $icon ) . '"><span class="dashicons dashicons-' . esc_attr( $icon ) . '" aria-hidden="true"></span> ' . esc_html( $texts[ null === $sign ? 2 : ( $sign ? 0 : 1 ) ] ) . '</li>';
		}
		echo '</ul></section>';

		echo '<section><h3>' . esc_html__( 'Username', 'pixelated-origin-lock' ) . ' ' . View::help_popover( 'pxol-username-' . $id, __( 'A username is typed into a form, and Cloudflare® never lists what a form contained. (Enterprise accounts can record it, but only encrypted.) A stopped request does not reach WordPress either, so nothing here can have seen it. What Origin Lock can do is look in its login record for an account that signed in from the same IP address, when those are kept, or else from the same country within 30 minutes afterwards.', 'pixelated-origin-lock' ) ) . '</h3>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Escaped in help_popover().
		$names = $manager ? $item['accounts'] : array();
		foreach ( $names as $account ) {
			$user = get_userdata( $account['user_id'] );
			if ( $user && null === $account['minutes'] ) {
				/* translators: %s: username */
				echo '<p>' . esc_html( sprintf( __( '%s signed in from the same IP address, so it may have been them.', 'pixelated-origin-lock' ), $user->user_login ) ) . '</p>';
			} elseif ( $user ) {
				/* translators: 1: username, 2: number of minutes */
				echo '<p>' . esc_html( sprintf( _n( '%1$s signed in from the same country within %2$d minute afterwards, so it may have been them.', '%1$s signed in from the same country within %2$d minutes afterwards, so it may have been them.', $account['minutes'] + 1, 'pixelated-origin-lock' ), $user->user_login, $account['minutes'] + 1 ) ) . '</p>';
			}
		}
		if ( ! $names ) {
			echo '<p>' . esc_html__( 'Not known.', 'pixelated-origin-lock' ) . '</p>';
		}
		echo '</section>';

		echo '</div><div><section><h3>' . esc_html__( 'What to check', 'pixelated-origin-lock' ) . '</h3><ol>';
		foreach ( self::checks( $item ) as $check ) {
			echo '<li>' . esc_html( $check ) . '</li>';
		}
		echo '</ol></section>';

		echo '<section><h3>' . esc_html__( 'If it was a mistake', 'pixelated-origin-lock' ) . '</h3><p>' . esc_html( BlockExplainer::source_fix( (string) $event['source'] ) ) . '</p></section></div>';

		View::original_values( $event, trim( $event['method'] . ' ' . $event['path'] ) );
		echo '<div class="pxol-event-actions">';
		$filter = array(
			'country' => (string) $event['country'],
			'rule'    => Activity::rule_name( $event ),
			'when'    => (string) WEEK_IN_SECONDS,
		);
		echo '<a href="' . esc_url( LatestTable::url( new EventFilter( $filter ) ) ) . '">' . esc_html__( 'Show similar requests under Latest', 'pixelated-origin-lock' ) . '</a>';
		if ( $manager ) {
			echo '<a class="pxol-cf-link" href="' . esc_url( DashboardLinks::event_url( (string) $event['ray'] ) ) . '" target="_blank" rel="noopener noreferrer">' . esc_html__( 'Open this event in Cloudflare®', 'pixelated-origin-lock' ) . ' <span class="dashicons dashicons-external" aria-hidden="true"></span><span class="screen-reader-text"> ' . esc_html__( '(opens in a new tab)', 'pixelated-origin-lock' ) . '</span></a>';
			echo DashboardLinks::html( DashboardLinks::SECURITY_RULES ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Escaped in html().
			if ( ! $item['hidden'] ) {
				View::button(
					'pxol_event_visibility',
					__( 'Hide this one', 'pixelated-origin-lock' ),
					'small',
					array(
						'pxol_event' => $id,
						'pxol_hide'  => '1',
						'pxol_upto'  => (string) $item['last'],
					)
				);
			}
			View::button(
				'pxol_event_visibility',
				$item['hidden'] ? __( 'Show again', 'pixelated-origin-lock' ) : __( 'Hide this and ones like it', 'pixelated-origin-lock' ),
				'small',
				array(
					'pxol_event' => $id,
					'pxol_hide'  => $item['hidden'] ? '' : '1',
				)
			);
		}
		echo '</div></div></details>';
	}

	/**
	 * Read an event's rule from Cloudflare and print it. Managers only.
	 *
	 * @param array<string, mixed> $event Stored event.
	 */
	public static function rule( array $event ): void {
		try {
			$rule = LiveRule::read( (string) $event['source'], (string) ( $event['rule_id'] ?? '' ) );
		} catch ( OriginLockException $e ) {
			View::error_entry( ErrorCatalog::get( $e->error_code(), $e->context() ) );
			return;
		}
		if ( 'no_permission' === $rule['error'] ) {
			echo '<p>' . wp_kses( View::place_links( __( 'To see the rule itself here, give the API token the App Security > Zone WAF > Read permission, under Token permissions (Settings > Key and Cloudflare®).', 'pixelated-origin-lock' ) ), array( 'a' => array( 'href' => true ) ) ) . '</p>';
			return;
		}
		if ( 'absent' === $rule['error'] ) {
			echo '<p>' . esc_html__( 'This rule is no longer in Cloudflare®. It may have been deleted or replaced since.', 'pixelated-origin-lock' ) . '</p>';
			return;
		}
		if ( '' !== $rule['error'] ) {
			echo '<p>' . esc_html__( 'Cloudflare® could not be asked for this rule just now. Try again in a few minutes.', 'pixelated-origin-lock' ) . '</p>';
			return;
		}
		echo '' !== $rule['words'] ? '<p>' . esc_html( $rule['words'] ) . '</p>' : '';
		echo $rule['enabled'] ? '' : '<p>' . esc_html__( 'The rule is turned off now.', 'pixelated-origin-lock' ) . '</p>';
		echo '<pre class="pxol-expression"><code>' . esc_html( $rule['expression'] ) . '</code></pre>';
		echo '<p class="description">' . esc_html__( 'This is the rule as it is in Cloudflare® now. Origin Lock does not store it.', 'pixelated-origin-lock' ) . ' ' . View::help_popover( 'pxol-live-' . md5( (string) $event['ray'] . $event['rule_id'] ), __( 'A rule can hold things best kept out of the database and its backups, such as IP addresses that are let through, or a secret path or header. A stored copy would also go out of date. So it is read from Cloudflare® each time you open an event. If the rule was changed since, it may differ from the one that stopped this request.', 'pixelated-origin-lock' ) ) . '</p>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Escaped in help_popover().
	}
}
