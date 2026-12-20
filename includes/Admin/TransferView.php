<?php
/**
 * Settings > Import/Export.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock\Admin;

use Pixelated\OriginLock\Transfer;

/**
 * The export and import cards, and the review of a file waiting to be imported.
 */
final class TransferView {

	/**
	 * The whole tab.
	 */
	public static function render(): void {
		$held = Transfer::held();
		if ( $held ) {
			self::review( $held );
		}
		self::export_card();
		self::import_card();
	}

	/**
	 * The rule every import follows, said the same way on both cards.
	 */
	private static function protection_note(): void {
		echo '<p><strong>' . esc_html__( 'Whether protection is on is not exported, and an import never turns protection on or off.', 'pixelated-origin-lock' ) . '</strong> ' . esc_html__( 'After importing, turn protection on from the Origin Lock dashboard, where it is tested through Cloudflare® first.', 'pixelated-origin-lock' ) . '</p>';
	}

	/**
	 * Export: what goes in the file, what never does, and the download.
	 */
	private static function export_card(): void {
		echo '<div class="pxol-card"><h2>' . esc_html__( 'Export settings', 'pixelated-origin-lock' ) . '</h2>';
		echo '<p>' . esc_html__( 'Copy this site\'s Origin Lock settings to another site, for example when you look after several sites on the same hosting.', 'pixelated-origin-lock' ) . '</p>';
		/* translators: %s: list of settings groups */
		echo '<p>' . esc_html( sprintf( __( 'The file holds: %s.', 'pixelated-origin-lock' ), implode( ', ', Transfer::groups() ) ) ) . ' ' . esc_html__( 'For Access, it holds the roles and the email addresses of the people chosen; on the other site they match administrator-level roles and administrators with the same email address.', 'pixelated-origin-lock' ) . '</p>';
		echo '<p>' . esc_html__( 'Security settings are never exported: the Cloudflare® API token, the secret key (and any previous or pending key), the Cloudflare® domain and account, this server\'s addresses, the hosts the header rule covers, and the connection variable found on this server. Set these up on each site.', 'pixelated-origin-lock' ) . '</p>';
		self::protection_note();
		echo '<p>';
		View::button( 'pxol_export', __( 'Download export file', 'pixelated-origin-lock' ), 'primary', array(), false, 'download' );
		echo '</p>';
		echo '<details class="pxol-export-copy"><summary>' . esc_html__( 'Or copy it as text', 'pixelated-origin-lock' ) . '</summary>';
		View::code_block( Transfer::export_json() );
		echo '</details></div>';
	}

	/**
	 * Import: upload or paste.
	 */
	private static function import_card(): void {
		echo '<div class="pxol-card"><h2>' . esc_html__( 'Import settings', 'pixelated-origin-lock' ) . '</h2>';
		echo '<p>' . esc_html__( 'Upload an export file from another site, or paste its contents. Before anything is saved, you see what would change and choose which groups to import.', 'pixelated-origin-lock' ) . '</p>';
		self::protection_note();
		echo '<p class="description">' . esc_html__( 'The file must be exactly as Origin Lock exported it. If it holds anything else, such as a protection mode, a key or a token, the whole file is rejected.', 'pixelated-origin-lock' ) . '</p>';
		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" enctype="multipart/form-data">';
		Actions::fields( 'pxol_import_review' );
		echo '<input type="hidden" name="_pxol_return" value="' . esc_attr( Admin::url( Admin::PAGE_SETTINGS, array( 'tab' => 'transfer' ) ) ) . '">';
		echo '<table class="form-table" role="presentation"><tbody>';
		echo '<tr><th scope="row"><label for="pxol-import-file">' . esc_html__( 'Export file', 'pixelated-origin-lock' ) . '</label></th><td><input type="file" id="pxol-import-file" name="pxol_import_file" accept=".json,application/json"></td></tr>';
		echo '<tr><th scope="row"><label for="pxol-import-text">' . esc_html__( 'Or paste it', 'pixelated-origin-lock' ) . '</label></th><td><textarea id="pxol-import-text" name="pxol_import_text" rows="6" class="large-text code" spellcheck="false"></textarea></td></tr>';
		echo '</tbody></table>';
		submit_button( __( 'Review import', 'pixelated-origin-lock' ), 'secondary' );
		echo '</form></div>';
	}

	/**
	 * Review: one collapsible group per part of the file, each unticked.
	 *
	 * @param array{groups: array<string, array<string, mixed>>, meta: array<string, string>} $held File waiting for review.
	 */
	private static function review( array $held ): void {
		$review = Transfer::review( $held['groups'] );
		$meta   = $held['meta'];
		echo '<div class="pxol-card pxol-import-review" id="pxol-import-review"><h2>' . esc_html__( 'Review the import', 'pixelated-origin-lock' ) . '</h2>';
		if ( '' !== ( $meta['site'] ?? '' ) ) {
			$time    = strtotime( (string) ( $meta['exported'] ?? '' ) );
			$when    = $time ? (string) wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), $time ) : '?';
			$version = (string) ( $meta['version'] ?? '' );
			/* translators: 1: site address, 2: date, 3: plugin version */
			echo '<p>' . esc_html( sprintf( __( 'From %1$s, exported %2$s (Origin Lock %3$s).', 'pixelated-origin-lock' ), $meta['site'], $when, $version ? $version : '?' ) ) . '</p>';
		}
		echo '<p>' . esc_html__( 'Tick each group to import. Ticked groups replace this site\'s settings shown under "This site now"; unticked groups stay as they are. Open a group to see its settings.', 'pixelated-origin-lock' ) . '</p>';

		View::form_open( 'pxol_import_apply', array(), 'pxol-import-form' );
		echo '<p><button type="button" class="button pxol-select-all" hidden>' . esc_html__( 'Select all', 'pixelated-origin-lock' ) . '</button></p>';
		foreach ( $review as $group => $entry ) {
			$id      = 'pxol-import-' . $group;
			$changes = count( array_filter( $entry['rows'], static fn( $row ) => $row[3] ) );
			if ( ! $entry['available'] ) {
				$badge = '<span class="pxol-badge pxol-badge-warn">' . esc_html__( 'Cannot be used here', 'pixelated-origin-lock' ) . '</span>';
			} elseif ( $changes ) {
				/* translators: %d: number of settings */
				$badge = '<span class="pxol-badge pxol-badge-info">' . esc_html( sprintf( _n( '%d change', '%d changes', $changes, 'pixelated-origin-lock' ), $changes ) ) . '</span>';
			} else {
				$badge = '<span class="pxol-badge">' . esc_html__( 'Same as this site', 'pixelated-origin-lock' ) . '</span>';
			}
			echo '<details class="pxol-import-group" id="' . esc_attr( $id ) . '"' . ( 'access' === $group && $entry['available'] ? ' open' : '' ) . '>';
			echo '<summary><label><input type="checkbox" name="pxol_import_groups[]" value="' . esc_attr( $group ) . '"' . disabled( ! $entry['available'], true, false ) . '> ' . esc_html( 'access' === $group ? __( 'Apply the Access settings', 'pixelated-origin-lock' ) : $entry['label'] ) . '</label> ' . $badge . '</summary>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- $badge is escaped above.
			echo '<div class="pxol-import-body">';
			if ( 'access' === $group && $entry['available'] ) {
				echo '<p>' . esc_html__( 'The file lists who can manage Origin Lock, and some of them match this site. Do you want to use the same Access settings here? Only administrator-level roles, and administrators with the same email address, are used.', 'pixelated-origin-lock' ) . '</p>';
			}
			echo '<table class="widefat striped pxol-import-table"><thead><tr><th scope="col">' . esc_html__( 'Setting', 'pixelated-origin-lock' ) . '</th><th scope="col">' . esc_html__( 'This site now', 'pixelated-origin-lock' ) . '</th><th scope="col">' . esc_html__( 'From the file', 'pixelated-origin-lock' ) . '</th></tr></thead><tbody>';
			foreach ( $entry['rows'] as $row ) {
				echo '<tr' . ( $row[3] ? ' class="pxol-import-changed"' : '' ) . '><th scope="row">' . esc_html( $row[0] ) . '</th><td>' . esc_html( $row[1] ) . '</td><td>' . ( $row[3] ? '<strong>' . esc_html( $row[2] ) . '</strong> <span class="screen-reader-text">' . esc_html__( '(changes)', 'pixelated-origin-lock' ) . '</span>' : esc_html( $row[2] ) ) . '</td></tr>';
			}
			echo '</tbody></table>';
			foreach ( $entry['notes'] as $note ) {
				echo '<p class="description">' . esc_html( $note ) . '</p>';
			}
			echo '</div></details>';
		}
		echo '<p class="submit">';
		submit_button( __( 'Import selected settings', 'pixelated-origin-lock' ), 'primary', 'submit', false );
		echo '</p></form>';
		View::button( 'pxol_import_cancel', __( 'Cancel import', 'pixelated-origin-lock' ) );
		echo '</div>';
	}
}
