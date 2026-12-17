<?php
/**
 * Pre-escaped HTML fragment.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock\Admin;

/**
 * Marks a string as already-escaped HTML, so table helpers print it as is.
 */
final class Html implements \Stringable {

	/**
	 * Wrap escaped HTML.
	 *
	 * @param string $html Escaped HTML.
	 */
	public function __construct( private string $html ) {}

	/**
	 * The HTML.
	 */
	public function __toString(): string {
		return $this->html;
	}
}
