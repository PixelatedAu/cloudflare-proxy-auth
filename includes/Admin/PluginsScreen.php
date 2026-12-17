<?php
/**
 * What administrators who do not manage Origin Lock can do with it on the
 * Plugins and Updates screens.
 *
 * When access is limited to chosen people (Settings > Access), everyone
 * else still sees the plugin listed, with "Managed by ..." where the links
 * would be. They cannot deactivate it (see Access::protect_plugin()),
 * update it, replace it by uploading a zip, change its automatic updates or
 * edit its files. Automatic updates still run, because they run in the
 * background rather than as a person.
 *
 * This keeps the plugin out of reach on screen; anyone with file, database
 * or WP-CLI access can still change it.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock\Admin;

use Pixelated\OriginLock\Access;
use Pixelated\OriginLock\AutoUpdates;
use Pixelated\OriginLock\Errors\ErrorCatalog;
use const Pixelated\OriginLock\PLUGIN_FILE;

/**
 * Plugins screen restrictions.
 */
final class PluginsScreen {

	/**
	 * Hook everything up.
	 */
	public static function register(): void {
		$file = self::file();
		add_action( "after_plugin_row_{$file}", array( self::class, 'update_row' ), 9, 2 );
		add_filter( 'plugin_auto_update_setting_html', array( self::class, 'auto_update_html' ), 10, 2 );
		add_filter( 'pre_update_site_option_' . AutoUpdates::OPTION, array( self::class, 'keep_auto_update_choice' ), 10, 2 );
		add_filter( 'upgrader_source_selection', array( self::class, 'guard_upgrade' ), 10, 4 );
		add_action( 'load-update-core.php', array( self::class, 'updates_screen' ) );
		add_action( 'load-plugin-editor.php', array( self::class, 'guard_editor' ) );
		add_action( 'wp_ajax_edit-theme-plugin-file', array( self::class, 'guard_editor_save' ), 0 );
	}

	/**
	 * The plugin's basename.
	 */
	private static function file(): string {
		return plugin_basename( PLUGIN_FILE );
	}

	/**
	 * Whether the signed-in person is held back: logged in, but not one of
	 * the people who manage the plugin. Background tasks (automatic updates,
	 * cron) and WP-CLI are not.
	 */
	public static function held_back(): bool {
		if ( defined( 'WP_CLI' ) && WP_CLI ) {
			return false;
		}
		return is_user_logged_in() && ! Access::current_user_can();
	}

	/**
	 * The catalogue entry explaining who can do it.
	 *
	 * @return array<string, mixed>
	 */
	private static function refusal(): array {
		return ErrorCatalog::get( 'managed_by_others', array( 'managers' => Access::managers_label() ) );
	}

	/**
	 * "Managed by ..." in the plugin's row, in place of its links.
	 *
	 * @param array<string, string> $links Action links.
	 * @return array<string, string>
	 */
	public static function managed_by_links( array $links ): array {
		unset( $links['deactivate'], $links['activate'], $links['delete'] );
		$links['pxol_managed_by'] = '<span class="pxol-managed-by">' . esc_html(
			sprintf(
				/* translators: %s: who manages the plugin, such as "Editor (role) and Jane Smith" */
				__( 'Managed by %s', 'pixelated-origin-lock' ),
				Access::managers_label()
			)
		) . '</span>';
		return $links;
	}

	/**
	 * In place of WordPress's "update now" row: say that an update is
	 * available and who can install it. Runs just before WordPress's own row,
	 * which it removes.
	 *
	 * @param string               $file        Plugin basename.
	 * @param array<string, mixed> $plugin_data Plugin header data.
	 */
	public static function update_row( $file, $plugin_data ): void {
		if ( ! self::held_back() || ! current_user_can( 'update_plugins' ) ) {
			return;
		}
		$current = get_site_transient( 'update_plugins' );
		if ( ! isset( $current->response[ $file ] ) ) {
			return;
		}
		remove_action( "after_plugin_row_{$file}", 'wp_plugin_update_row', 10 );

		$response = $current->response[ $file ];
		$slug     = $response->slug ?? dirname( $file );
		$columns  = _get_list_table( 'WP_Plugins_List_Table', array( 'screen' => get_current_screen() ) )->get_column_count();
		$message  = sprintf(
			/* translators: 1: plugin name, 2: version number, 3: who manages the plugin */
			__( 'There is a new version of %1$s available (%2$s). Only %3$s can update it.', 'pixelated-origin-lock' ),
			wp_strip_all_tags( (string) ( $plugin_data['Name'] ?? '' ) ),
			(string) ( $response->new_version ?? '' ),
			Access::managers_label()
		);
		if ( AutoUpdates::enabled() && AutoUpdates::available() ) {
			$message .= ' ' . __( 'It will be updated automatically.', 'pixelated-origin-lock' );
		}
		printf(
			'<tr class="plugin-update-tr%1$s" id="%2$s" data-slug="%3$s" data-plugin="%4$s"><td colspan="%5$d" class="plugin-update colspanchange"><div class="update-message notice inline notice-warning notice-alt"><p>%6$s</p></div></td></tr>',
			is_plugin_active( $file ) ? ' active' : '',
			esc_attr( $slug . '-update' ),
			esc_attr( $slug ),
			esc_attr( $file ),
			(int) $columns,
			esc_html( $message )
		);
	}

	/**
	 * The automatic updates column: show the setting, without the link to
	 * change it.
	 *
	 * @param string $html        Column HTML.
	 * @param string $plugin_file Plugin basename.
	 * @return string
	 */
	public static function auto_update_html( $html, $plugin_file ) {
		if ( self::file() !== $plugin_file || ! self::held_back() ) {
			return $html;
		}
		$text = AutoUpdates::enabled()
			? __( 'Auto-updates enabled', 'pixelated-origin-lock' )
			: __( 'Auto-updates disabled', 'pixelated-origin-lock' );
		return '<span class="pxol-auto-update-note">' . esc_html( $text ) . '</span>';
	}

	/**
	 * Keep Origin Lock's automatic-update setting as it was when someone who
	 * does not manage it changes the list (for example with the bulk action).
	 * Their changes to other plugins go through.
	 *
	 * @param mixed $value     New list.
	 * @param mixed $old_value Old list.
	 * @return mixed
	 */
	public static function keep_auto_update_choice( $value, $old_value ) {
		if ( ! self::held_back() ) {
			return $value;
		}
		$file = self::file();
		$was  = in_array( $file, (array) $old_value, true );
		$list = array_values( array_diff( (array) $value, array( $file ) ) );
		if ( $was ) {
			$list[] = $file;
		}
		return $list;
	}

	/**
	 * Refuse updating, or replacing by uploading a zip, for people who do not
	 * manage the plugin. Automatic updates are not affected.
	 *
	 * @param string|\WP_Error     $source        Unpacked package folder.
	 * @param string               $remote_source Download folder.
	 * @param \WP_Upgrader|null    $upgrader      Upgrader.
	 * @param array<string, mixed> $hook_extra    Details of the job.
	 * @return string|\WP_Error
	 */
	public static function guard_upgrade( $source, $remote_source = '', $upgrader = null, $hook_extra = array() ) {
		if ( is_wp_error( $source ) || ! self::held_back() ) {
			return $source;
		}
		if ( $upgrader && class_exists( 'Automatic_Upgrader_Skin', false ) && $upgrader->skin instanceof \Automatic_Upgrader_Skin ) {
			return $source;
		}
		$file    = self::file();
		$is_ours = ( isset( $hook_extra['plugin'] ) && $hook_extra['plugin'] === $file )
			|| basename( untrailingslashit( (string) $source ) ) === basename( dirname( PLUGIN_FILE ) );
		if ( ! $is_ours ) {
			return $source;
		}
		$entry = self::refusal();
		return new \WP_Error( 'pxol_managed_by_others', $entry['title'] . '. ' . $entry['explanation'] );
	}

	/**
	 * Updates screen: leave Origin Lock out of the list of plugins to update,
	 * and say who can update it.
	 */
	public static function updates_screen(): void {
		if ( ! self::held_back() ) {
			return;
		}
		add_action( 'after_core_auto_updates_settings', array( self::class, 'start_hiding_update' ) );
		add_action( 'core_upgrade_preamble', array( self::class, 'stop_hiding_update' ) );
	}

	/**
	 * Just before the plugin list on the Updates screen (after WordPress has
	 * checked for updates and saved the result, so nothing filtered is saved).
	 */
	public static function start_hiding_update(): void {
		$current = get_site_transient( 'update_plugins' );
		if ( isset( $current->response[ self::file() ] ) ) {
			$name = get_plugin_data( PLUGIN_FILE, false, true )['Name'] ?? '';
			echo '<div class="notice notice-info inline"><p>' . esc_html(
				sprintf(
					/* translators: 1: plugin name, 2: who manages the plugin */
					__( 'An update for %1$s is available. Only %2$s can update it.', 'pixelated-origin-lock' ),
					$name,
					Access::managers_label()
				)
			) . '</p></div>';
		}
		add_filter( 'site_transient_update_plugins', array( self::class, 'without_update' ) );
	}

	/**
	 * After the plugin list.
	 */
	public static function stop_hiding_update(): void {
		remove_filter( 'site_transient_update_plugins', array( self::class, 'without_update' ) );
	}

	/**
	 * The update list without Origin Lock (a copy; the stored value is not
	 * changed).
	 *
	 * @param mixed $value Update data.
	 * @return mixed
	 */
	public static function without_update( $value ) {
		if ( is_object( $value ) && isset( $value->response[ self::file() ] ) ) {
			$value    = clone $value;
			$response = $value->response;
			unset( $response[ self::file() ] );
			$value->response = $response;
		}
		return $value;
	}

	/**
	 * Whether an editor request is for one of the plugin's files.
	 *
	 * @param string $plugin Requested plugin.
	 * @param string $file   Requested file.
	 */
	private static function editor_targets_us( string $plugin, string $file ): bool {
		$dir = dirname( self::file() ) . '/';
		return 0 === strpos( $plugin, $dir ) || self::file() === $plugin || 0 === strpos( $file, $dir );
	}

	/**
	 * Plugin file editor: refuse to open Origin Lock's files. With no plugin
	 * chosen, WordPress opens the first plugin in the list, which may be this
	 * one.
	 */
	public static function guard_editor(): void {
		if ( ! self::held_back() ) {
			return;
		}
		// phpcs:disable WordPress.Security.NonceVerification.Recommended -- Only refuses; reads which plugin is being opened.
		$plugin = isset( $_REQUEST['plugin'] ) ? sanitize_text_field( wp_unslash( $_REQUEST['plugin'] ) ) : '';
		$file   = isset( $_REQUEST['file'] ) ? sanitize_text_field( wp_unslash( $_REQUEST['file'] ) ) : '';
		// phpcs:enable
		if ( '' === $plugin && '' === $file ) {
			$plugin = (string) array_key_first( get_plugins() );
		}
		if ( ! self::editor_targets_us( $plugin, $file ) ) {
			return;
		}
		$entry = self::refusal();
		wp_die(
			esc_html( $entry['explanation'] ),
			esc_html( $entry['title'] ),
			array(
				'response'  => 403,
				'back_link' => true,
			)
		);
	}

	/**
	 * Plugin file editor: refuse to save Origin Lock's files.
	 */
	public static function guard_editor_save(): void {
		if ( ! self::held_back() ) {
			return;
		}
		// phpcs:disable WordPress.Security.NonceVerification.Missing -- Only refuses; WordPress checks the nonce before saving.
		$plugin = isset( $_POST['plugin'] ) ? sanitize_text_field( wp_unslash( $_POST['plugin'] ) ) : '';
		$file   = isset( $_POST['file'] ) ? sanitize_text_field( wp_unslash( $_POST['file'] ) ) : '';
		// phpcs:enable
		if ( ! self::editor_targets_us( $plugin, $file ) ) {
			return;
		}
		$entry = self::refusal();
		wp_send_json_error(
			array(
				'code'    => 'pxol_managed_by_others',
				'message' => $entry['title'] . '. ' . $entry['explanation'],
			),
			403
		);
	}
}
