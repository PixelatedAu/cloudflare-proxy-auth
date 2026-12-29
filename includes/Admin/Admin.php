<?php
/**
 * Admin screens.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock\Admin;

use Pixelated\OriginLock\Access;
use Pixelated\OriginLock\Guard;
use Pixelated\OriginLock\Pause;
use Pixelated\OriginLock\Notices;
use Pixelated\OriginLock\Settings;
use const Pixelated\OriginLock\PLUGIN_FILE;
use const Pixelated\OriginLock\VERSION;

/**
 * Registers the menu, pages, assets and admin notices.
 */
final class Admin {

	public const PAGE_DASHBOARD = 'pxol';
	public const PAGE_WIZARD    = 'pxol-wizard';
	public const PAGE_SETTINGS  = 'pxol-settings';
	public const PAGE_LOGS      = 'pxol-logs';
	public const PAGE_ACTIVITY  = 'pxol-activity';

	/**
	 * The copyright line at the foot of Origin Lock's own pages (other admin
	 * pages keep WordPress's text).
	 *
	 * @param string|mixed $text WordPress's footer text.
	 * @return string|mixed
	 */
	public static function footer_text( $text ) {
		$screen = function_exists( 'get_current_screen' ) ? get_current_screen() : null;
		if ( ! $screen || false === strpos( (string) $screen->id, 'pxol' ) ) {
			return $text;
		}
		return sprintf(
			/* translators: 1: plugin name, 2: version, 3: copyright holder */
			esc_html__( '%1$s %2$s. Copyright © 2026 %3$s. Free software under the GNU General Public License v3 or later.', 'pixelated-origin-lock' ),
			esc_html__( 'Pixelated Origin Lock for Cloudflare®', 'pixelated-origin-lock' ),
			esc_html( VERSION ),
			'<a href="https://pixelated.com.au" target="_blank" rel="noopener">Pixelated</a>'
		);
	}

	/**
	 * Hook everything up.
	 */
	public static function register(): void {
		add_action( 'admin_menu', array( self::class, 'menu' ) );
		add_filter( 'submenu_file', array( self::class, 'wizard_menu_item' ) );
		add_action( 'admin_enqueue_scripts', array( self::class, 'assets' ) );
		add_action( 'admin_notices', array( self::class, 'global_notice' ) );
		add_filter( 'admin_footer_text', array( self::class, 'footer_text' ) );
		add_filter( 'plugin_action_links_' . plugin_basename( PLUGIN_FILE ), array( self::class, 'action_links' ) );
		add_action( 'admin_footer-plugins.php', array( DeactivateDialog::class, 'render' ) );
		PluginsScreen::register();
		Actions::register();
		CsvExport::register();
		DashboardWidget::register();
	}

	/**
	 * Admin menu.
	 */
	public static function menu(): void {
		if ( ! Access::current_user_can() ) {
			if ( Access::viewer() ) {
				// Other administrators: the dashboard's Activity and Trends tabs, read-only, as the only item.
				add_menu_page(
					__( 'Origin Lock', 'pixelated-origin-lock' ),
					__( 'Origin Lock', 'pixelated-origin-lock' ),
					'manage_options',
					self::PAGE_ACTIVITY,
					array( self::class, 'render_dashboard' ),
					self::menu_icon(),
					81
				);
			}
			return;
		}
		add_menu_page(
			__( 'Origin Lock', 'pixelated-origin-lock' ),
			__( 'Origin Lock', 'pixelated-origin-lock' ),
			Access::CAP,
			self::PAGE_DASHBOARD,
			array( self::class, 'render_dashboard' ),
			self::menu_icon(),
			81
		);
		$pages = array(
			self::PAGE_DASHBOARD => array( __( 'Dashboard', 'pixelated-origin-lock' ), 'render_dashboard' ),
			self::PAGE_WIZARD    => array( __( 'Setup Wizard', 'pixelated-origin-lock' ), 'render_wizard' ),
			self::PAGE_SETTINGS  => array( __( 'Settings', 'pixelated-origin-lock' ), 'render_settings' ),
			self::PAGE_LOGS      => array( __( 'Logs', 'pixelated-origin-lock' ), 'render_logs' ),
		);
		foreach ( $pages as $slug => $page ) {
			// Once set up, the wizard is reached from Settings only: registered without a parent, it has no menu item.
			$parent = self::PAGE_WIZARD === $slug && self::configured() ? '' : self::PAGE_DASHBOARD;
			$title  = $page[0] . ' ‹ ' . __( 'Origin Lock', 'pixelated-origin-lock' );
			$hook   = add_submenu_page( $parent, $title, $page[0], Access::CAP, $slug, array( self::class, $page[1] ) );
			if ( '' === $parent && $hook ) {
				// A page without a menu item has no title, and its menu would stay closed.
				add_action(
					'load-' . $hook,
					static function () use ( $title ) {
						$GLOBALS['title']                    = $title; // phpcs:ignore WordPress.WP.GlobalVariablesOverride.Prohibited -- The admin page title WordPress could not find.
						$GLOBALS['_wp_real_parent_file'][''] = self::PAGE_DASHBOARD; // phpcs:ignore WordPress.WP.GlobalVariablesOverride.Prohibited -- Only on this screen: open the Origin Lock menu.
					}
				);
			}
		}
		// Cloudflare activity had its own page until 0.9.5: keep its address working.
		$hook = add_submenu_page( '', __( 'Origin Lock', 'pixelated-origin-lock' ), '', Access::CAP, self::PAGE_ACTIVITY, array( self::class, 'render_dashboard' ) );
		if ( $hook ) {
			add_action( 'load-' . $hook, array( Dashboard::class, 'redirect_activity' ) );
		}
		self::add_count_bubble();
	}

	/**
	 * The admin menu icon: a cloud with a padlock, as an SVG data URI.
	 * WordPress recolours the fill to match the admin colour scheme; the
	 * grey is the default scheme's, shown until that happens.
	 */
	public static function menu_icon(): string {
		$svg = '<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24"><path fill="#a7aaad" d="M6.5 18H13v2H6.5c-1.5 0-2.81-.5-3.89-1.57C1.54 17.38 1 16.09 1 14.58q0-1.95 1.17-3.48C3.34 9.57 4 9.43 5.25 9.15c.42-1.53 1.25-2.77 2.5-3.72S10.42 4 12 4c1.95 0 3.6.68 4.96 2.04c1.12 1.12 1.77 2.46 1.97 3.96c-.7 0-1.37.19-1.98.46a4.8 4.8 0 0 0-1.41-3C14.56 6.5 13.38 6 12 6s-2.56.5-3.54 1.46C7.5 8.44 7 9.62 7 11h-.5c-.97 0-1.79.34-2.47 1.03c-.69.68-1.03 1.5-1.03 2.47s.34 1.79 1.03 2.5c.68.66 1.5 1 2.47 1m16.5-.7v3.5c0 .6-.6 1.2-1.3 1.2h-5.5c-.6 0-1.2-.6-1.2-1.3v-3.5c0-.6.6-1.2 1.2-1.2v-1.5c0-1.4 1.4-2.5 2.8-2.5s2.8 1.1 2.8 2.5V16c.6 0 1.2.6 1.2 1.3m-2.5-2.8c0-.8-.7-1.3-1.5-1.3s-1.5.5-1.5 1.3V16h3z"/></svg>';
		return 'data:image/svg+xml;base64,' . base64_encode( $svg ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_encode -- Menu icon data URI, as WordPress expects.
	}

	/**
	 * Whether the plugin has been set up: the wizard was finished, or
	 * protection was turned on without it. Until then the dashboard invites
	 * people to the wizard and the menu lists it; afterwards it is reached
	 * from Settings ("Run the Setup Wizard again").
	 */
	public static function configured(): bool {
		return (bool) Settings::get( 'wizard_completed' ) || Settings::MODE_OFF !== Settings::get( 'mode' );
	}

	/**
	 * Keep Origin Lock > Settings highlighted in the menu while the wizard,
	 * which has no menu item once set up, is open.
	 *
	 * @param string|mixed $submenu_file The current submenu item.
	 * @return string|mixed
	 */
	public static function wizard_menu_item( $submenu_file ) {
		global $plugin_page;
		if ( self::PAGE_WIZARD === $plugin_page && self::configured() ) {
			return self::PAGE_SETTINGS;
		}
		return $submenu_file;
	}

	/**
	 * The messages at the top of the Origin Lock dashboard, in order: the
	 * "not set up yet" prompt, the emergency switch, then the notices. The
	 * dashboard shows exactly these and the menu bubble counts them (all
	 * but the setup prompt), so the two always match.
	 *
	 * @return array<int, string|array<string, mixed>> 'setup', 'emergency', or a notice entry.
	 */
	public static function top_messages(): array {
		$messages = array();
		if ( ! self::configured() ) {
			$messages[] = 'setup';
		}
		if ( Guard::bypassed() ) {
			$messages[] = 'emergency';
		}
		return array_merge( $messages, Notices::rendered() );
	}

	/**
	 * How many messages wait at the top of the Origin Lock dashboard. The
	 * "not set up yet" prompt is an invitation, not a message, so a fresh
	 * install shows no number.
	 */
	public static function attention_count(): int {
		return count( array_filter( self::top_messages(), static fn( $m ) => 'setup' !== $m ) );
	}

	/**
	 * A count bubble on the "Origin Lock" menu and its Dashboard item, like
	 * the one WordPress shows for plugin updates. Added after the pages are
	 * registered, so the menu title used for page hook names stays plain.
	 */
	private static function add_count_bubble(): void {
		global $menu, $submenu;
		if ( ! Access::current_user_can() ) {
			return;
		}
		$count = self::attention_count();
		if ( $count < 1 ) {
			return;
		}
		$bubble = sprintf(
			' <span class="awaiting-mod count-%1$d"><span class="pending-count" aria-hidden="true">%2$s</span></span><span class="screen-reader-text">%3$s</span>',
			$count,
			esc_html( number_format_i18n( $count ) ),
			/* translators: %s: number of messages */
			esc_html( sprintf( _n( '%s message needs attention', '%s messages need attention', $count, 'pixelated-origin-lock' ), number_format_i18n( $count ) ) )
		);
		// phpcs:disable WordPress.WP.GlobalVariablesOverride.Prohibited -- Adding the bubble to our own menu items, as WordPress core does for its own.
		foreach ( (array) $menu as $i => $item ) {
			if ( self::PAGE_DASHBOARD === ( $item[2] ?? '' ) ) {
				$menu[ $i ][0] .= $bubble;
			}
		}
		foreach ( (array) ( $submenu[ self::PAGE_DASHBOARD ] ?? array() ) as $i => $item ) {
			if ( self::PAGE_DASHBOARD === ( $item[2] ?? '' ) ) {
				$submenu[ self::PAGE_DASHBOARD ][ $i ][0] .= $bubble;
			}
		}
		// phpcs:enable
	}

	/**
	 * Styles and scripts on the plugin's pages only.
	 *
	 * @param string $hook Page hook.
	 */
	public static function assets( $hook ): void {
		if ( false === strpos( (string) $hook, 'pxol' ) ) {
			return;
		}
		$base = plugin_dir_url( PLUGIN_FILE );
		wp_enqueue_style( 'pxol-admin', $base . 'assets/css/admin.css', array(), VERSION );
		wp_add_inline_style( 'pxol-admin', BlocksChart::styles() );
		wp_enqueue_script( 'pxol-admin', $base . 'assets/js/admin.js', array(), VERSION, true );
		wp_localize_script(
			'pxol-admin',
			'pxolAdmin',
			array(
				'copied'        => __( 'Copied', 'pixelated-origin-lock' ),
				'show'          => __( 'Show', 'pixelated-origin-lock' ),
				'hide'          => __( 'Hide', 'pixelated-origin-lock' ),
				'confirm'       => __( 'Are you sure?', 'pixelated-origin-lock' ),
				'ajaxUrl'       => admin_url( 'admin-ajax.php' ),
				'connectFailed' => __( 'The request failed. Check your connection and try again; if it keeps failing, the plugin log has details.', 'pixelated-origin-lock' ),
				'refresh'       => __( 'Show the rule settings', 'pixelated-origin-lock' ),
				'rayLoading'    => __( 'Asking Cloudflare®…', 'pixelated-origin-lock' ),
				/* translators: 1: position, 2: number of blocks, e.g. "3 of 25" */
				'rayPosition'   => __( '%1$s of %2$s', 'pixelated-origin-lock' ),
				'rayFailed'     => __( 'Cloudflare® could not be asked just now. Check your connection and try again.', 'pixelated-origin-lock' ),
				/* translators: 1: first row, 2: last row, 3: number of rows */
				'latestCount'   => __( '%1$s–%2$s of %3$s', 'pixelated-origin-lock' ),
				/* translators: %s: number of rows that match the filters */
				'latestNone'    => __( 'None of %s match these filters.', 'pixelated-origin-lock' ),
				'first'         => __( 'First', 'pixelated-origin-lock' ),
				'last'          => __( 'Last', 'pixelated-origin-lock' ),
				'filters'       => __( 'Filters', 'pixelated-origin-lock' ),
				/* translators: %s: text a request has to contain */
				'contains'      => __( 'Contains "%s"', 'pixelated-origin-lock' ),
				/* translators: %s: number of choices in a list, 2 or more */
				'options'       => __( '%s choices', 'pixelated-origin-lock' ),
				'oneOption'     => __( '1 choice', 'pixelated-origin-lock' ),
				'noOptions'     => __( 'No choices match', 'pixelated-origin-lock' ),
				/* translators: %s: filter, e.g. "Country: China" */
				'removeFilter'  => __( 'Remove the filter "%s"', 'pixelated-origin-lock' ),
				/* translators: %s: number of requests, 2 or more */
				'about'         => __( 'About these %s requests', 'pixelated-origin-lock' ),
				'chart'         => __( 'When they were stopped', 'pixelated-origin-lock' ),
				/* translators: 1: number of requests, 2: first time, 3: last time, 4: most in one column, 5: length of a column, e.g. "5 minutes" */
				'chartAbout'    => __( '%1$s requests from %2$s to %3$s, at most %4$s in %5$s', 'pixelated-origin-lock' ),
				/* translators: %s: length of time, e.g. "5 minutes" */
				'chartStep'     => __( 'Each column is %s.', 'pixelated-origin-lock' ),
				'chartSteps'    => self::chart_steps(),
				'blocked'       => __( 'Blocked', 'pixelated-origin-lock' ),
				'challenged'    => __( 'Challenged', 'pixelated-origin-lock' ),
				'locale'        => str_replace( '_', '-', determine_locale() ),
				'timeZone'      => wp_timezone_string(),
				'utcOffset'     => (int) wp_timezone()->getOffset( new \DateTimeImmutable() ),
				'refreshing'    => __( 'Asking Cloudflare®…', 'pixelated-origin-lock' ),
				/* translators: %s: number of requests, 2 or more */
				'fresh'         => __( '%s new requests.', 'pixelated-origin-lock' ),
				'freshOne'      => __( '1 new request.', 'pixelated-origin-lock' ),
				'freshNone'     => __( 'Nothing new.', 'pixelated-origin-lock' ),
				'aboutOne'      => __( 'About this request', 'pixelated-origin-lock' ),
				'summary'       => array(
					'path'    => __( 'What they asked for', 'pixelated-origin-lock' ),
					'rule'    => __( 'Which rules stopped them', 'pixelated-origin-lock' ),
					'country' => __( 'Where they came from', 'pixelated-origin-lock' ),
					'ip'      => __( 'Which IP addresses', 'pixelated-origin-lock' ),
					'agent'   => __( 'Which browsers and tools', 'pixelated-origin-lock' ),
					'feature' => __( 'Which features stopped them', 'pixelated-origin-lock' ),
				),
			)
		);
	}

	/**
	 * Lengths a column of the chart above "Latest" can have.
	 *
	 * @return array<int, array{0: int, 1: string}> Seconds and their name.
	 */
	private static function chart_steps(): array {
		$out = array();
		foreach ( array( 1, 5, 10, 30 ) as $n ) {
			/* translators: %d: number of seconds */
			$out[] = array( $n, sprintf( _n( '%d second', '%d seconds', $n, 'pixelated-origin-lock' ), $n ) );
		}
		foreach ( array( 1, 5, 10, 30 ) as $n ) {
			/* translators: %d: number of minutes */
			$out[] = array( $n * MINUTE_IN_SECONDS, sprintf( _n( '%d minute', '%d minutes', $n, 'pixelated-origin-lock' ), $n ) );
		}
		foreach ( array( 1, 3, 6, 12 ) as $n ) {
			/* translators: %d: number of hours */
			$out[] = array( $n * HOUR_IN_SECONDS, sprintf( _n( '%d hour', '%d hours', $n, 'pixelated-origin-lock' ), $n ) );
		}
		foreach ( array( 1, 2, 3 ) as $n ) {
			/* translators: %d: number of days */
			$out[] = array( $n * DAY_IN_SECONDS, sprintf( _n( '%d day', '%d days', $n, 'pixelated-origin-lock' ), $n ) );
		}
		return $out;
	}

	/**
	 * A short notice on other admin pages when something needs attention.
	 */
	public static function global_notice(): void {
		if ( ! Access::current_user_can() ) {
			return;
		}
		$screen = function_exists( 'get_current_screen' ) ? get_current_screen() : null;
		if ( $screen && false !== strpos( (string) $screen->id, 'pxol' ) ) {
			return;
		}
		if ( Pause::active() ) {
			echo '<div class="notice notice-warning"><p><strong>' . esc_html__( 'Origin Lock blocking is paused', 'pixelated-origin-lock' ) . '</strong> ' . esc_html( Pause::until_label() ) . '. ';
			echo '<a href="' . esc_url( self::url( self::PAGE_DASHBOARD ) ) . '">' . esc_html__( 'Resume blocking', 'pixelated-origin-lock' ) . '</a></p></div>';
		}
		if ( Guard::bypassed() ) {
			printf(
				'<div class="notice notice-warning"><p><strong>%s</strong> %s</p></div>',
				esc_html__( 'Origin Lock is turned off by PXOL_EMERGENCY_DISABLE in wp-config.php.', 'pixelated-origin-lock' ),
				esc_html__( 'Your site is not protected. Remove that line when you have finished.', 'pixelated-origin-lock' )
			);
		}
		$serious = array_filter( Notices::rendered(), static fn( $n ) => in_array( $n['severity'], array( 'critical', 'error' ), true ) );
		if ( ! $serious ) {
			return;
		}
		$first = reset( $serious );
		printf(
			'<div class="notice notice-error"><p><strong>%s</strong> %s <a href="%s">%s</a></p></div>',
			esc_html__( 'Origin Lock:', 'pixelated-origin-lock' ),
			esc_html( $first['title'] ),
			esc_url( admin_url( 'admin.php?page=' . self::PAGE_DASHBOARD ) ),
			esc_html__( 'See what to do', 'pixelated-origin-lock' )
		);
	}

	/**
	 * Links on the Plugins screen.
	 *
	 * @param string[] $links Links.
	 * @return string[]
	 */
	public static function action_links( $links ) {
		if ( ! Access::current_user_can() ) {
			// People who cannot manage the plugin cannot deactivate it either (see Access::protect_plugin()).
			return PluginsScreen::managed_by_links( $links );
		}
		$label = self::configured() ? __( 'Dashboard', 'pixelated-origin-lock' ) : __( 'Set up', 'pixelated-origin-lock' );
		$page  = self::configured() ? self::PAGE_DASHBOARD : self::PAGE_WIZARD;
		array_unshift( $links, '<a href="' . esc_url( admin_url( 'admin.php?page=' . $page ) ) . '">' . esc_html( $label ) . '</a>' );
		return $links;
	}

	/**
	 * Dashboard page.
	 */
	public static function render_dashboard(): void {
		self::render( 'dashboard' );
	}

	/**
	 * Wizard page.
	 */
	public static function render_wizard(): void {
		self::render( 'wizard' );
	}

	/**
	 * Settings page.
	 */
	public static function render_settings(): void {
		self::render( 'settings' );
	}

	/**
	 * Logs page.
	 */
	public static function render_logs(): void {
		self::render( 'logs' );
	}

	/**
	 * Include a view inside the common page frame. Any unexpected error is
	 * logged and explained rather than breaking the screen.
	 *
	 * @param string $view View name.
	 */
	private static function render( string $view ): void {
		if ( ! Access::current_user_can() && ! ( 'dashboard' === $view && Access::viewer() ) ) {
			wp_die( esc_html__( 'You are not allowed to manage Origin Lock.', 'pixelated-origin-lock' ), 403 );
		}
		echo '<div class="wrap pxol-wrap">';
		View::flash_messages();
		try {
			include __DIR__ . '/views/' . $view . '.php';
		} catch ( \Throwable $e ) {
			$id = \Pixelated\OriginLock\Logger::exception( $e, \Pixelated\OriginLock\Logger::CH_SYSTEM, array( 'view' => $view ) );
			View::error_entry(
				\Pixelated\OriginLock\Errors\ErrorCatalog::get(
					'unknown',
					array(
						'detail' => $e->getMessage(),
						'log_id' => $id ? $id : '?',
					)
				)
			);
		}
		echo '</div>';
	}

	/**
	 * URL of a plugin page.
	 *
	 * @param string               $page Page slug.
	 * @param array<string, mixed> $args Extra query args.
	 */
	public static function url( string $page, array $args = array() ): string {
		return add_query_arg( array_merge( array( 'page' => $page ), $args ), admin_url( 'admin.php' ) );
	}
}
