<?php
/**
 * Integration contract.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock\Integrations;

/**
 * What another plugin can tell Origin Lock about itself.
 *
 * Integrations describe; Origin Lock decides. An integration only answers
 * questions about its plugin: it cannot approve an exception, change
 * Cloudflare or see tokens. Every method must be quick, change nothing and
 * make no remote requests. One that fails is skipped and logged.
 *
 * Only the first few questions must be answered; the rest default to "nothing
 * to say". This is a class rather than an interface so that later versions
 * can add questions without breaking integrations already written. Register
 * with the pxol_integrations filter (see Registry::all()).
 */
abstract class Integration {

	public const SECURITY = 'security';
	public const TOOL     = 'tool';

	/**
	 * The contract version the integration was written for (Registry::CONTRACT
	 * at the time). Write the number, not the constant.
	 */
	abstract public function contract(): int;

	/**
	 * Unique name: lowercase letters, digits and hyphens.
	 */
	abstract public function id(): string;

	/**
	 * The plugin's name, as people know it.
	 */
	abstract public function name(): string;

	/**
	 * SECURITY for a security plugin, TOOL for one that connects an outside service.
	 */
	public function kind(): string {
		return self::SECURITY;
	}

	/**
	 * Whether the plugin is running. Nothing else is asked when it is not.
	 */
	abstract public function active(): bool;

	/**
	 * The plugin's version, or '' if unknown.
	 */
	public function version(): string {
		return '';
	}

	/**
	 * For a tool: whether it is connected to its service. Null when unknown,
	 * or when it does not connect to one.
	 */
	public function connected(): ?bool {
		return null;
	}

	/**
	 * The login page's address if the plugin moved it, or '' if it did not.
	 * Must be on this site.
	 */
	public function login_url(): string {
		return '';
	}

	/**
	 * The address the plugin records for the visitor making this request.
	 * Null when it does not use one, or it cannot be read without side
	 * effects. Origin Lock compares it and never stores or shows it.
	 */
	public function visitor_address(): ?string {
		return null;
	}

	/**
	 * How to make the plugin use the visitor's address, for when it does not.
	 */
	public function address_fix(): ?Fix {
		return null;
	}

	/**
	 * What must stay reachable for the plugin to work. A need is a request:
	 * a person approves each exception.
	 *
	 * @return Need[]
	 */
	public function needs(): array {
		return array();
	}

	/**
	 * Things worth knowing about how the plugin works with Origin Lock and
	 * Cloudflare, each with a fix where there is one.
	 *
	 * @param Site $site How this site is set up.
	 * @return Finding[]
	 */
	public function findings( Site $site ): array {
		unset( $site );
		return array();
	}
}
