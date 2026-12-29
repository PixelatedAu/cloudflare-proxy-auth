<?php
/**
 * A fix for something an integration reports.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock\Integrations;

/**
 * What to do, and the admin page to do it on.
 */
final class Fix {

	/**
	 * Create a fix.
	 *
	 * @param string $text  What to do, in plain words.
	 * @param string $page  Page within /wp-admin/, e.g. "admin.php?page=example". Never a full address, so a fix cannot lead off the site.
	 * @param string $label Link text, e.g. "Open Example settings".
	 * @param bool   $network Whether the page is in the network admin, on multisite.
	 */
	public function __construct(
		public readonly string $text,
		public readonly string $page = '',
		public readonly string $label = '',
		public readonly bool $network = false
	) {}

	/**
	 * The page's address, or '' if there is none (or it is not an admin page).
	 */
	public function url(): string {
		if ( ! preg_match( '/^[a-z0-9_-]+\.php(\?|#|$)/i', $this->page ) ) {
			return '';
		}
		return $this->network ? network_admin_url( $this->page ) : admin_url( $this->page );
	}
}
