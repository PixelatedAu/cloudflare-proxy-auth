<?php
/**
 * Something an integration reports.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock\Integrations;

/**
 * One thing worth knowing about a plugin, with a fix where there is one.
 */
final class Finding {

	/** A person should look at this. */
	public const LOOK = 'look';

	/** Worth knowing; nothing is wrong. */
	public const INFO = 'info';

	/**
	 * Create a finding.
	 *
	 * @param string   $id      Unique within the integration: lowercase letters, digits and hyphens.
	 * @param string   $status  LOOK or INFO; anything else counts as INFO.
	 * @param string   $title   Short title.
	 * @param string   $meaning What it means, in plain words.
	 * @param Fix|null $fix     What to do about it.
	 */
	public function __construct(
		public readonly string $id,
		public readonly string $status,
		public readonly string $title,
		public readonly string $meaning,
		public readonly ?Fix $fix = null
	) {}
}
