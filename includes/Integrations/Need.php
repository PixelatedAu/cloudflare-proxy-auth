<?php
/**
 * Something an integration needs left open.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock\Integrations;

/**
 * One way in that a plugin or its service relies on. The ways are a fixed
 * list, so an integration can never ask for the login page or the admin.
 */
final class Need {

	/** /wp-admin/admin-ajax.php, which the public site uses too. */
	public const ADMIN_AJAX = 'admin_ajax';

	/** Requests this server makes to its own site. */
	public const SELF_REQUESTS = 'self_requests';

	/** Requests to the public site that the plugin checks the signature of. */
	public const SIGNED_REQUESTS = 'signed_requests';

	/** Signed requests to the REST API. */
	public const SIGNED_REST = 'signed_rest';

	/** The xmlrpc.php address Jetpack uses (?for=jetpack). */
	public const XMLRPC_JETPACK = 'xmlrpc_jetpack';

	/**
	 * Create a need.
	 *
	 * @param string $way    One of the constants above.
	 * @param string $reason What it is used for, in plain words.
	 */
	public function __construct(
		public readonly string $way,
		public readonly string $reason
	) {}

	/**
	 * Every way, with its label.
	 *
	 * @return array<string, string>
	 */
	public static function ways(): array {
		return array(
			self::ADMIN_AJAX      => __( 'admin-ajax.php, which the public site uses too', 'pixelated-origin-lock' ),
			self::SELF_REQUESTS   => __( 'Requests from this server to its own site', 'pixelated-origin-lock' ),
			self::SIGNED_REQUESTS => __( 'Signed requests to the public site', 'pixelated-origin-lock' ),
			self::SIGNED_REST     => __( 'Signed requests to the REST API', 'pixelated-origin-lock' ),
			self::XMLRPC_JETPACK  => __( 'xmlrpc.php, only the address Jetpack uses', 'pixelated-origin-lock' ),
		);
	}
}
