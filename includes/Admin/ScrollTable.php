<?php
/**
 * Tables whose rows scroll under a fixed header, with an expand button.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock\Admin;

defined( 'ABSPATH' ) || exit;

/**
 * Markup for a scrolling table section: a heading with an expand button on
 * its right, then a box whose rows scroll while the header row stays put
 * (admin.css: .pxol-scroll; admin.js expands it).
 *
 * Usage: open() prints the section, heading and box; print the table; then
 * close(). The box is a keyboard-focusable region named by the heading, so it
 * can be scrolled without a mouse. The button is hidden until the script
 * runs, since it does nothing without it.
 */
final class ScrollTable {

	/**
	 * Open a section.
	 *
	 * @param string $id      Unique id; the heading's id is "{id}-title".
	 * @param string $heading Heading text.
	 * @param string $tag     Heading element, h2 or h3.
	 * @param bool   $fixed   Whether the rows always take the full height (else up to it).
	 * @param string $about   What the table shows, under the heading.
	 * @param string $csv     CsvExport table for a download button, or ''.
	 */
	public static function open( string $id, string $heading, string $tag = 'h3', bool $fixed = true, string $about = '', string $csv = '' ): void {
		$tag   = 'h2' === $tag ? 'h2' : 'h3';
		$title = $id . '-title';
		echo '<div class="pxol-scroll-section" id="' . esc_attr( $id ) . '">';
		echo '<div class="pxol-scroll-head"><' . $tag . ' id="' . esc_attr( $title ) . '">' . esc_html( $heading ) . '</' . $tag . '>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- $tag is h2 or h3.
		if ( '' !== $csv ) {
			CsvExport::form( $csv, $heading );
		}
		echo '<button type="button" class="pxol-icon-button pxol-expand" aria-expanded="false" aria-controls="' . esc_attr( $id ) . '" hidden'
			/* translators: %s: table heading */
			. ' data-pxol-expand="' . esc_attr( sprintf( __( 'Expand "%s"', 'pixelated-origin-lock' ), $heading ) ) . '"'
			/* translators: %s: table heading */
			. ' data-pxol-collapse="' . esc_attr( sprintf( __( 'Collapse "%s"', 'pixelated-origin-lock' ), $heading ) ) . '">'
			. '<span class="dashicons dashicons-editor-expand" aria-hidden="true"></span>'
			/* translators: %s: table heading */
			. '<span class="screen-reader-text">' . esc_html( sprintf( __( 'Expand "%s"', 'pixelated-origin-lock' ), $heading ) ) . '</span>'
			. '</button></div>';
		if ( '' !== $about ) {
			echo '<p class="description pxol-scroll-about">' . esc_html( $about ) . '</p>';
		}
		echo '<div class="pxol-scroll' . ( $fixed ? ' is-fixed' : '' ) . '" role="region" tabindex="0" aria-labelledby="' . esc_attr( $title ) . '">';
	}

	/**
	 * Close the box and the section.
	 */
	public static function close(): void {
		echo '</div></div>';
	}
}
