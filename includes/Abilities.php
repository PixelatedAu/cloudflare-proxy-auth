<?php
/**
 * WordPress Abilities API (WordPress 6.9+): lets AI assistants and other
 * clients (through the WordPress MCP Adapter or the REST API) read the
 * plugin's status and logs, run its checks, pause or resume blocking,
 * rotate the key, and turn automatic updates and .htaccess debug mode on
 * or off. Only people allowed to manage the plugin can use them.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock;

use Pixelated\OriginLock\Cloudflare\Activity;
use Pixelated\OriginLock\Cloudflare\BlockExplainer;
use Pixelated\OriginLock\Cloudflare\Connector;
use Pixelated\OriginLock\Cloudflare\DashboardLinks;
use Pixelated\OriginLock\Cloudflare\IpRanges;
use Pixelated\OriginLock\Cloudflare\OriginCertificate;
use Pixelated\OriginLock\Admin\NotableCard;
use Pixelated\OriginLock\Cloudflare\NotableEvents;
use Pixelated\OriginLock\Cloudflare\RuleContext;
use Pixelated\OriginLock\Cloudflare\SecurityChecks;
use Pixelated\OriginLock\Cloudflare\SslMode;
use Pixelated\OriginLock\Cloudflare\TokenPermissions;
use Pixelated\OriginLock\Cloudflare\UserAgent;
use Pixelated\OriginLock\Errors\ErrorCatalog;
use Pixelated\OriginLock\Errors\OriginLockException;
use Pixelated\OriginLock\Integrations\Report;

/**
 * Registers the plugin's abilities.
 */
final class Abilities {

	public const CATEGORY = 'pixelated-origin-lock';

	public const GET_STATUS     = 'pixelated-origin-lock/get-status';
	public const RUN_CHECKS     = 'pixelated-origin-lock/run-checks';
	public const GET_LOG        = 'pixelated-origin-lock/get-log';
	public const PAUSE          = 'pixelated-origin-lock/pause';
	public const RESUME         = 'pixelated-origin-lock/resume';
	public const ROTATE_KEY     = 'pixelated-origin-lock/rotate-key';
	public const AUTO_UPDATES   = 'pixelated-origin-lock/set-auto-updates';
	public const HTACCESS_DEBUG = 'pixelated-origin-lock/set-htaccess-debug';
	public const GET_ACTIVITY   = 'pixelated-origin-lock/get-cloudflare-activity';
	public const GET_NOTABLE    = 'pixelated-origin-lock/get-notable-events';
	public const LOOKUP_RAY     = 'pixelated-origin-lock/lookup-ray-id';
	public const GET_CHECKS     = 'pixelated-origin-lock/get-security-checks';
	public const GET_PLUGINS    = 'pixelated-origin-lock/get-other-plugins';
	public const EXPORT         = 'pixelated-origin-lock/export-settings';

	/**
	 * Hook in, only where WordPress has the Abilities API.
	 */
	public static function register(): void {
		if ( ! function_exists( 'wp_register_ability' ) ) {
			return;
		}
		/**
		 * Filters whether the plugin registers its abilities (for AI assistants
		 * and the REST API). Return false to keep them off.
		 *
		 * @param bool $enabled Default true.
		 */
		if ( ! apply_filters( 'pxol_abilities_enabled', true ) ) {
			return;
		}
		add_action( 'wp_abilities_api_categories_init', array( self::class, 'register_category' ) );
		add_action( 'wp_abilities_api_init', array( self::class, 'register_abilities' ) );
	}

	/**
	 * The category the abilities are listed under.
	 */
	public static function register_category(): void {
		wp_register_ability_category(
			self::CATEGORY,
			array(
				'label'       => __( 'Origin Lock for Cloudflare®', 'pixelated-origin-lock' ),
				'description' => __( 'Check and manage the protection that blocks visitors who do not come through Cloudflare®.', 'pixelated-origin-lock' ),
			)
		);
	}

	/**
	 * Register every ability.
	 */
	public static function register_abilities(): void {
		$status_schema = self::status_schema();

		self::add(
			self::GET_STATUS,
			array(
				'label'            => __( 'Get Origin Lock status', 'pixelated-origin-lock' ),
				'description'      => __( 'Whether the site only accepts traffic that comes through Cloudflare®: the protection mode, any problems that need attention, whether blocking is paused, the key, how many requests were blocked in the last 24 hours, and the encryption between Cloudflare® and the server (the SSL/TLS mode and the certificate on this server). Read-only.', 'pixelated-origin-lock' ),
				'execute_callback' => array( self::class, 'status' ),
				'output_schema'    => $status_schema,
				'annotations'      => array(
					'readonly'    => true,
					'destructive' => false,
					'idempotent'  => true,
				),
			)
		);

		self::add(
			self::RUN_CHECKS,
			array(
				'label'            => __( 'Run Origin Lock checks', 'pixelated-origin-lock' ),
				'description'      => __( 'Checks the certificate this server presents and reads the Cloudflare® SSL/TLS mode and security settings again (as "Check now" does; get-security-checks then shows the security results), then returns the same status as get-status. Changes nothing but the stored check results.', 'pixelated-origin-lock' ),
				'execute_callback' => array( self::class, 'run_checks' ),
				'output_schema'    => $status_schema,
				'annotations'      => array(
					'readonly'    => false,
					'destructive' => false,
					'idempotent'  => true,
				),
			)
		);

		self::add(
			self::GET_LOG,
			array(
				'label'            => __( 'Get Origin Lock log entries', 'pixelated-origin-lock' ),
				'description'      => __( 'Recent entries from the plugin\'s log, newest first: blocked requests (channel "enforcement"), key changes, Cloudflare® API calls, .htaccess repairs and errors. Filter by level, channel or text. Read-only.', 'pixelated-origin-lock' ),
				'execute_callback' => array( self::class, 'log' ),
				'input_schema'     => array(
					'type'                 => 'object',
					'properties'           => array(
						'level'   => array(
							'type'        => 'string',
							'enum'        => Logger::levels(),
							'description' => __( 'Only entries at this level.', 'pixelated-origin-lock' ),
						),
						'channel' => array(
							'type'        => 'string',
							'enum'        => array_keys( Logger::channels() ),
							'description' => __( 'Only entries from this part of the plugin. "enforcement" lists blocked requests.', 'pixelated-origin-lock' ),
						),
						'search'  => array(
							'type'        => 'string',
							'maxLength'   => 200,
							'description' => __( 'Only entries whose message, details, IP address or URL contain this text.', 'pixelated-origin-lock' ),
						),
						'limit'   => array(
							'type'        => 'integer',
							'minimum'     => 1,
							'maximum'     => 100,
							'default'     => 20,
							'description' => __( 'How many entries to return (1 to 100).', 'pixelated-origin-lock' ),
						),
					),
					'additionalProperties' => false,
					'default'              => array(),
				),
				'output_schema'    => array(
					'type'       => 'object',
					'properties' => array(
						'total'   => array(
							'type'        => 'integer',
							'description' => __( 'How many entries match, in all.', 'pixelated-origin-lock' ),
						),
						'entries' => array(
							'type'  => 'array',
							'items' => array(
								'type'       => 'object',
								'properties' => array(
									'id'          => array( 'type' => 'integer' ),
									'time'        => array(
										'type'   => 'string',
										'format' => 'date-time',
									),
									'level'       => array( 'type' => 'string' ),
									'channel'     => array( 'type' => 'string' ),
									'message'     => array( 'type' => 'string' ),
									'repeats'     => array(
										'type'        => 'integer',
										'description' => 'How many times the same blocked request came within that minute.',
									),
									'details'     => array( 'type' => array( 'object', 'null' ) ),
									'ip'          => array( 'type' => 'string' ),
									'request_uri' => array( 'type' => 'string' ),
								),
							),
						),
					),
				),
				'annotations'      => array(
					'readonly'    => true,
					'destructive' => false,
					'idempotent'  => true,
				),
			)
		);

		$share_list = static fn( string $name ) => array(
			'type'  => 'array',
			'items' => array(
				'type'       => 'object',
				'properties' => array(
					$name   => array( 'type' => 'string' ),
					'share' => array(
						'type'        => 'number',
						'description' => __( 'Estimated share of blocked and challenged requests, in percent.', 'pixelated-origin-lock' ),
					),
				),
			),
		);
		$strings    = array(
			'type'  => 'array',
			'items' => array( 'type' => 'string' ),
		);
		$rule_list  = $share_list( 'rule' );

		$rule_list['items']['properties'] += array(
			'meaning' => array(
				'type'        => 'string',
				'description' => __( 'What the rule or feature protects against, in plain words; may be empty.', 'pixelated-origin-lock' ),
			),
			'cves'    => $strings,
			'links'   => $strings,
		);

		$counts = array(
			'type'       => array( 'object', 'null' ),
			'properties' => array(
				'blocked'    => array( 'type' => 'integer' ),
				'challenged' => array( 'type' => 'integer' ),
				'total'      => array( 'type' => 'integer' ),
			),
		);

		self::add(
			self::GET_ACTIVITY,
			array(
				'label'            => __( 'Get Cloudflare® activity', 'pixelated-origin-lock' ),
				'description'      => __( 'What Cloudflare® blocked or challenged on this site before it reached the server: exact counts for the last 24 hours and 7 days, and, from the sampled Cloudflare® Security Events, the kinds of blocks, top paths, rules and countries, and the latest blocks with their Ray ID™ values. Reads a copy at most 15 minutes old. Includes visitors\' IP addresses only when the site keeps them (visitor_ips setting) and the user manages Origin Lock. Read-only; needs the plugin connected to Cloudflare® with the Analytics & Logs > Analytics > Read token permission.', 'pixelated-origin-lock' ),
				'execute_callback' => array( self::class, 'activity' ),
				'output_schema'    => array(
					'type'       => 'object',
					'properties' => array(
						'available'     => array(
							'type'        => 'boolean',
							'description' => __( 'Whether the plugin is connected to Cloudflare® with an API token.', 'pixelated-origin-lock' ),
						),
						'domain'        => array( 'type' => 'string' ),
						'updated'       => array(
							'type'   => array( 'string', 'null' ),
							'format' => 'date-time',
						),
						'error'         => array(
							'type'        => 'string',
							'description' => __( 'Empty when the last read worked; "no_permission" when the token lacks Analytics & Logs > Analytics > Read; otherwise why Cloudflare® could not be asked.', 'pixelated-origin-lock' ),
						),
						'last_24_hours' => $counts,
						'last_7_days'   => $counts,
						'kinds'         => $share_list( 'kind' ),
						'top_paths'     => $share_list( 'path' ),
						'top_rules'     => $rule_list,
						'top_countries' => $share_list( 'country' ),
						'top_ips'       => $share_list( 'ip' ),
						'top_browsers'  => $share_list( 'browser' ),
						'top_features'  => $share_list( 'feature' ),
						'latest'        => array(
							'type'  => 'array',
							'items' => array(
								'type'       => 'object',
								'properties' => array(
									'time'    => array(
										'type'   => 'string',
										'format' => 'date-time',
									),
									'action'  => array( 'type' => 'string' ),
									'method'  => array( 'type' => 'string' ),
									'path'    => array( 'type' => 'string' ),
									'rule'    => array( 'type' => 'string' ),
									'country' => array( 'type' => 'string' ),
									'ip'      => array( 'type' => 'string' ),
									'browser' => array( 'type' => 'string' ),
									'ray_id'  => array( 'type' => 'string' ),
								),
							),
						),
					),
				),
				'annotations'      => array(
					'readonly'    => true,
					'destructive' => false,
					'idempotent'  => true,
				),
			)
		);

		self::add(
			self::GET_NOTABLE,
			array(
				'label'            => __( 'Get notable events', 'pixelated-origin-lock' ),
				'description'      => __( 'Requests Cloudflare® stopped in the last 7 days that may have been a mistake: a real person, or a service the site uses. Each comes with the signs behind that guess, what to check and how to fix it. Events hidden on the Activity tab are left out. Reads stored data only; never includes IP addresses or usernames. Read-only.', 'pixelated-origin-lock' ),
				'execute_callback' => array( self::class, 'notable' ),
				'output_schema'    => array(
					'type'       => 'object',
					'properties' => array(
						'events' => array(
							'type'  => 'array',
							'items' => array(
								'type'       => 'object',
								'properties' => array(
									'title'    => array( 'type' => 'string' ),
									'verdict'  => array( 'type' => 'string' ),
									'why'      => array( 'type' => 'string' ),
									'rule'     => array( 'type' => 'string' ),
									'signs'    => array(
										'type'  => 'array',
										'items' => array( 'type' => 'string' ),
									),
									'check'    => array(
										'type'  => 'array',
										'items' => array( 'type' => 'string' ),
									),
									'fix'      => array( 'type' => 'string' ),
									'method'   => array( 'type' => 'string' ),
									'path'     => array( 'type' => 'string' ),
									'country'  => array( 'type' => 'string' ),
									'ips'      => array(
										'type'  => 'array',
										'items' => array( 'type' => 'string' ),
									),
									'browser'  => array( 'type' => 'string' ),
									'requests' => array( 'type' => 'integer' ),
									'last'     => array(
										'type'   => 'string',
										'format' => 'date-time',
									),
									'ray_id'   => array( 'type' => 'string' ),
								),
							),
						),
					),
				),
				'annotations'      => array(
					'readonly'    => true,
					'destructive' => false,
					'idempotent'  => true,
				),
			)
		);

		self::add(
			self::LOOKUP_RAY,
			array(
				'label'            => __( 'Look up a Cloudflare® Ray ID™', 'pixelated-origin-lock' ),
				'description'      => __( 'Explains why Cloudflare® blocked a request: give the Ray ID™ shown at the bottom of the Cloudflare® block page. Returns which Cloudflare® feature or rule acted, the request, and what to do if it was a mistake. Searches up to 30 days back; Cloudflare® keeps only a sample, so some requests cannot be found. Read-only.', 'pixelated-origin-lock' ),
				'execute_callback' => array( self::class, 'lookup_ray' ),
				'input_schema'     => array(
					'type'                 => 'object',
					'properties'           => array(
						'ray_id' => array(
							'type'        => 'string',
							'minLength'   => 16,
							'maxLength'   => 100,
							'description' => __( 'The Ray ID™, for example 8f2a1b3c4d5e6f70 or 8f2a1b3c4d5e6f70-SYD.', 'pixelated-origin-lock' ),
						),
					),
					'required'             => array( 'ray_id' ),
					'additionalProperties' => false,
				),
				'output_schema'    => array(
					'type'       => 'object',
					'properties' => array(
						'ray_id'  => array( 'type' => 'string' ),
						'found'   => array( 'type' => 'boolean' ),
						'verdict' => array( 'type' => 'string' ),
						'advice'  => array( 'type' => 'string' ),
						'time'    => array(
							'type'   => array( 'string', 'null' ),
							'format' => 'date-time',
						),
						'method'  => array( 'type' => 'string' ),
						'path'    => array( 'type' => 'string' ),
						'part'    => array( 'type' => 'string' ),
						'country' => array( 'type' => 'string' ),
						'ip'      => array( 'type' => 'string' ),
						'browser' => array( 'type' => 'string' ),
						'rule'    => array( 'type' => 'string' ),
					),
				),
				'annotations'      => array(
					'readonly'    => true,
					'destructive' => false,
					'idempotent'  => true,
				),
			)
		);

		self::add(
			self::GET_PLUGINS,
			array(
				'label'            => __( 'Check how other plugins work with Origin Lock', 'pixelated-origin-lock' ),
				'description'      => __( 'How the other security plugins on this site (Wordfence, Kadence Security) and outside tools (ManageWP, MainWP, Jetpack) work with Origin Lock and Cloudflare®: whether each records visitors\' own addresses rather than Cloudflare® ones, whether the login page was moved, conflicts with a fix, and what each tool relies on. Each item has a status: look (needs a look), info, ok or not_checked. The addresses are compared for the request that runs this ability and never returned; verified is false when that request did not verifiably come through Cloudflare®. Read-only.', 'pixelated-origin-lock' ),
				'execute_callback' => array( self::class, 'other_plugins' ),
				'output_schema'    => self::other_plugins_schema(),
				'annotations'      => array(
					'readonly'    => true,
					'destructive' => false,
					'idempotent'  => true,
				),
			)
		);

		self::add(
			self::GET_CHECKS,
			array(
				'label'            => __( 'Get Cloudflare® security checks', 'pixelated-origin-lock' ),
				'description'      => __( 'How the domain\'s Cloudflare® settings protect this WordPress site, from the last daily check: HTTPS settings (Always Use HTTPS, minimum TLS version, HSTS), whether a custom rule protects the login page, blocks on the WordPress admin or uploads, and the findings from Cloudflare® Security Insights. Each check has a status: look (needs a look), suggested (Cloudflare® suggests it, not known to be urgent), optional, ok or not_checked (the API token lacks a permission). Some have steps to follow, when to leave it, what to be careful with and how to undo it. may_cost means the fix may need a paid plan. fix_page is a page in WordPress where a person can apply the fix; assistants cannot. Hidden checks are marked. link is the Cloudflare® page where a check is fixed, when there is one. token_permissions lists the API token\'s permissions, what each is for and whether it works (ok, missing or unknown). Run run-checks first for fresh results. Read-only.', 'pixelated-origin-lock' ),
				'execute_callback' => array( self::class, 'security_checks' ),
				'output_schema'    => array(
					'type'       => 'object',
					'properties' => array(
						'checked'           => array(
							'type'   => array( 'string', 'null' ),
							'format' => 'date-time',
						),
						'checks'            => array(
							'type'  => 'array',
							'items' => array(
								'type'       => 'object',
								'properties' => array(
									'id'       => array( 'type' => 'string' ),
									'status'   => array(
										'type' => 'string',
										'enum' => array( SecurityChecks::LOOK, SecurityChecks::SUGGESTED, SecurityChecks::OPTIONAL, SecurityChecks::OK, SecurityChecks::NOT_CHECKED ),
									),
									'title'    => array( 'type' => 'string' ),
									'meaning'  => array( 'type' => 'string' ),
									'link'     => array( 'type' => 'string' ),
									'leave'    => array( 'type' => 'string' ),
									'careful'  => array( 'type' => 'string' ),
									'steps'    => array(
										'type'  => 'array',
										'items' => array( 'type' => 'string' ),
									),
									'undo'     => array( 'type' => 'string' ),
									'fix_page' => array( 'type' => 'string' ),
									'may_cost' => array( 'type' => 'boolean' ),
									'hidden'   => array( 'type' => 'boolean' ),
								),
							),
						),
						'token_permissions' => array(
							'type'  => 'array',
							'items' => array(
								'type'       => 'object',
								'properties' => array(
									'name'     => array( 'type' => 'string' ),
									'required' => array( 'type' => 'boolean' ),
									'purpose'  => array( 'type' => 'string' ),
									'status'   => array(
										'type' => 'string',
										'enum' => array( TokenPermissions::OK, TokenPermissions::MISSING, TokenPermissions::UNKNOWN ),
									),
								),
							),
						),
					),
				),
				'annotations'      => array(
					'readonly'    => true,
					'destructive' => false,
					'idempotent'  => true,
				),
			)
		);

		self::add(
			self::PAUSE,
			array(
				'label'            => __( 'Pause Origin Lock blocking', 'pixelated-origin-lock' ),
				'description'      => __( 'Stops blocking for a while, for troubleshooting: requests that do not come through Cloudflare® are allowed and logged until the time is up, then blocking turns back on by itself. 0 minutes pauses until resumed. Only works while blocking is on. This lowers the site\'s protection, so confirm with the person first.', 'pixelated-origin-lock' ),
				'execute_callback' => array( self::class, 'pause' ),
				'input_schema'     => array(
					'type'                 => 'object',
					'properties'           => array(
						'minutes' => array(
							'type'        => 'integer',
							'enum'        => Pause::DURATIONS,
							'description' => __( 'How long to pause, in minutes. 0 pauses until resumed.', 'pixelated-origin-lock' ),
						),
					),
					'required'             => array( 'minutes' ),
					'additionalProperties' => false,
				),
				'output_schema'    => $status_schema,
				'annotations'      => array(
					'readonly'    => false,
					'destructive' => true,
					'idempotent'  => false,
				),
			)
		);

		self::add(
			self::RESUME,
			array(
				'label'            => __( 'Resume Origin Lock blocking', 'pixelated-origin-lock' ),
				'description'      => __( 'Ends a pause and turns blocking back on. Does nothing when blocking is not paused.', 'pixelated-origin-lock' ),
				'execute_callback' => array( self::class, 'resume' ),
				'output_schema'    => $status_schema,
				'annotations'      => array(
					'readonly'    => false,
					'destructive' => false,
					'idempotent'  => true,
				),
			)
		);

		self::add(
			self::ROTATE_KEY,
			array(
				'label'            => __( 'Change the Origin Lock key', 'pixelated-origin-lock' ),
				'description'      => __( 'Changes the key (rotates it): creates a new one and updates the header rule in Cloudflare® through the API. The old key keeps working for one more hour, so nothing is blocked during the change. Only for sites whose key is managed automatically through the Cloudflare® API.', 'pixelated-origin-lock' ),
				'execute_callback' => array( self::class, 'rotate_key' ),
				'output_schema'    => $status_schema,
				'annotations'      => array(
					'readonly'    => false,
					'destructive' => false,
					'idempotent'  => false,
				),
			)
		);

		self::add(
			self::AUTO_UPDATES,
			array(
				'label'            => __( 'Turn Origin Lock automatic updates on or off', 'pixelated-origin-lock' ),
				'description'      => __( 'Sets whether WordPress installs new versions of Origin Lock by itself. Recommended on: when only chosen people manage Origin Lock, other administrators cannot update it. Fails if the site does not allow automatic plugin updates.', 'pixelated-origin-lock' ),
				'execute_callback' => array( self::class, 'set_auto_updates' ),
				'input_schema'     => array(
					'type'                 => 'object',
					'properties'           => array(
						'enabled' => array(
							'type'        => 'boolean',
							'description' => __( 'True to update automatically, false to update by hand.', 'pixelated-origin-lock' ),
						),
					),
					'required'             => array( 'enabled' ),
					'additionalProperties' => false,
				),
				'output_schema'    => $status_schema,
				'annotations'      => array(
					'readonly'    => false,
					'destructive' => false,
					'idempotent'  => true,
				),
			)
		);

		self::add(
			self::HTACCESS_DEBUG,
			array(
				'label'            => __( 'Turn Origin Lock .htaccess debug mode on or off', 'pixelated-origin-lock' ),
				'description'      => __( 'While on (for up to 7 days), emails about restored .htaccess rules include a copy of the file as it was before the fix, to find what keeps changing it. The copy can hold sensitive settings, so confirm with the person before turning it on, and turn it off once the cause is found. Only used when blocking is done in .htaccess.', 'pixelated-origin-lock' ),
				'execute_callback' => array( self::class, 'set_htaccess_debug' ),
				'input_schema'     => array(
					'type'                 => 'object',
					'properties'           => array(
						'enabled' => array(
							'type'        => 'boolean',
							'description' => __( 'True to turn it on for 7 days, false to turn it off.', 'pixelated-origin-lock' ),
						),
					),
					'required'             => array( 'enabled' ),
					'additionalProperties' => false,
				),
				'output_schema'    => $status_schema,
				'annotations'      => array(
					'readonly'    => false,
					'destructive' => true,
					'idempotent'  => true,
				),
			)
		);

		self::add(
			self::EXPORT,
			array(
				'label'            => __( 'Export Origin Lock settings', 'pixelated-origin-lock' ),
				'description'      => __( 'The settings export file, as Settings > Import/Export downloads it, to copy the setup to another site: method, blocking location, header name, how often the key changes, Cloudflare® IP list updates, Access (roles and email addresses), email alerts, logging and what happens on deactivation. Never holds the API token, keys, the Cloudflare® domain or account, server addresses, or whether protection is on. Import it from the other site\'s Settings > Import/Export, where each group is reviewed. Read-only.', 'pixelated-origin-lock' ),
				'execute_callback' => array( Transfer::class, 'export' ),
				'output_schema'    => array(
					'type'       => 'object',
					'properties' => array(
						'plugin'   => array( 'type' => 'string' ),
						'format'   => array( 'type' => 'integer' ),
						'version'  => array( 'type' => 'string' ),
						'exported' => array( 'type' => 'string' ),
						'site'     => array( 'type' => 'string' ),
						'settings' => array( 'type' => 'object' ),
					),
				),
				'annotations'      => array(
					'readonly'    => true,
					'destructive' => false,
					'idempotent'  => true,
				),
			)
		);
	}

	/**
	 * Register one ability with the shared settings.
	 *
	 * @param string               $name Ability name.
	 * @param array<string, mixed> $args Label, description, callback, schemas, annotations.
	 */
	private static function add( string $name, array $args ): void {
		$annotations = $args['annotations'];
		unset( $args['annotations'] );
		wp_register_ability(
			$name,
			array_merge(
				$args,
				array(
					'category'            => self::CATEGORY,
					'permission_callback' => array( self::class, 'can_manage' ),
					'meta'                => array(
						'annotations'  => $annotations,
						'public'       => true,
						'show_in_rest' => true,
						'mcp'          => array(
							'public' => true,
							'type'   => 'tool',
						),
					),
				)
			)
		);
	}

	/**
	 * Only people allowed to manage the plugin (see "Who can manage").
	 */
	public static function can_manage(): bool {
		return Access::current_user_can();
	}

	/**
	 * Current status.
	 *
	 * @return array<string, mixed>
	 */
	public static function status(): array {
		$settings = Settings::all();
		$health   = Health::check();
		$keys     = KeyManager::state();
		$until    = Pause::until();
		$mode     = SslMode::last();
		$cert     = OriginCertificate::last();
		$assess   = SslMode::assess( $mode, $cert );

		return array(
			'protected'            => (bool) $health['ok'],
			'message'              => (string) $health['message'],
			'problems'             => array_map( 'strval', (array) $health['problems'] ),
			'mode'                 => (string) $settings['mode'],
			'method'               => (string) $settings['method'],
			'blocking_in'          => (string) $settings['layer'],
			'paused'               => Pause::active(),
			'paused_until'         => 0 === $until ? null : ( Pause::INDEFINITE === $until ? 'until resumed' : gmdate( 'c', $until ) ),
			'emergency_switch'     => Guard::bypassed(),
			'key'                  => array(
				'source'       => (string) $settings['key_source'],
				'set'          => KeyManager::has_key(),
				'last_rotated' => $keys['rotated_at'] ? gmdate( 'c', (int) $keys['rotated_at'] ) : null,
				'rotates'      => Settings::KEY_SOURCE_API === $settings['key_source'] && $settings['rotate_daily'] ? Settings::rotation_label() : null,
			),
			'cloudflare_connected' => Connector::connected(),
			'zone'                 => (string) $settings['cf_zone_name'],
			'blocked_last_24h'     => Logger::blocked_since( time() - DAY_IN_SECONDS ),
			'htaccess_rules'       => (bool) Htaccess::status()['has_block'],
			'auto_updates'         => AutoUpdates::available() ? AutoUpdates::enabled() : null,
			'managed_by'           => Access::managers_label(),
			'htaccess_debug_until' => HtaccessDebug::active() ? gmdate( 'c', HtaccessDebug::until() ) : null,
			'ip_list_date'         => (string) IpRanges::current()['date'],
			'connection'           => array(
				'summary'        => $assess ? $assess['summary'] : ( $cert ? OriginCertificate::summary( $cert ) : null ),
				'advice'         => $assess ? $assess['advice'] : ( $cert ? OriginCertificate::advice( $cert ) : null ),
				'ssl_mode'       => $mode && '' !== (string) ( $mode['value'] ?? '' ) ? (string) $mode['value'] : null,
				'ssl_mode_error' => $mode && '' !== (string) ( $mode['error'] ?? '' ) ? (string) $mode['error'] : null,
				'certificate'    => $cert ? OriginCertificate::summary( $cert ) : null,
				'checked'        => $cert ? gmdate( 'c', (int) $cert['time'] ) : null,
			),
		);
	}

	/**
	 * Run the connection checks again, then report the status.
	 *
	 * @return array<string, mixed>|\WP_Error
	 */
	public static function run_checks() {
		return self::guard(
			static function () {
				OriginCertificate::check();
				SslMode::check();
				SecurityChecks::refresh();
				return self::status();
			}
		);
	}

	/**
	 * Recent log entries.
	 *
	 * @param array<string, mixed>|null $input level, channel, search, limit.
	 * @return array<string, mixed>
	 */
	public static function log( $input = null ): array {
		$input   = is_array( $input ) ? $input : array();
		$result  = Logger::query(
			array(
				'level'    => (string) ( $input['level'] ?? '' ),
				'channel'  => (string) ( $input['channel'] ?? '' ),
				'search'   => (string) ( $input['search'] ?? '' ),
				'per_page' => max( 1, min( 100, (int) ( $input['limit'] ?? 20 ) ) ),
			)
		);
		$entries = array();
		foreach ( $result['items'] as $row ) {
			$details   = json_decode( (string) $row->context, true );
			$entries[] = array(
				'id'          => (int) $row->id,
				'time'        => gmdate( 'c', (int) strtotime( $row->created_at . ' UTC' ) ),
				'level'       => (string) $row->level,
				'channel'     => (string) $row->channel,
				'message'     => (string) $row->message,
				'repeats'     => (int) ( $row->repeats ?? 1 ),
				'details'     => is_array( $details ) && $details ? $details : null,
				'ip'          => (string) $row->ip,
				'request_uri' => (string) $row->request_uri,
			);
		}
		return array(
			'total'   => (int) $result['total'],
			'entries' => $entries,
		);
	}

	/**
	 * How other plugins work with Origin Lock.
	 *
	 * @return array<string, mixed>
	 */
	public static function other_plugins(): array {
		return Report::build( $_SERVER ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Read-only; addresses are validated and compared, never returned.
	}

	/**
	 * Schema of other_plugins().
	 *
	 * @return array<string, mixed>
	 */
	private static function other_plugins_schema(): array {
		$text  = array( 'type' => 'string' );
		$items = array(
			'type'  => 'array',
			'items' => array(
				'type'       => 'object',
				'properties' => array(
					'id'        => $text,
					'status'    => array(
						'type' => 'string',
						'enum' => array( Report::LOOK, Report::INFO, Report::OK, Report::NOT_CHECKED ),
					),
					'title'     => $text,
					'meaning'   => $text,
					'fix'       => $text,
					'url'       => $text,
					'url_label' => $text,
				),
			),
		);
		return array(
			'type'       => 'object',
			'properties' => array(
				'verified'              => array( 'type' => 'boolean' ),
				'server'                => $items,
				'plugins'               => array(
					'type'  => 'array',
					'items' => array(
						'type'       => 'object',
						'properties' => array(
							'id'        => $text,
							'name'      => $text,
							'kind'      => $text,
							'version'   => $text,
							'connected' => array( 'type' => array( 'boolean', 'null' ) ),
							'login_url' => $text,
							'items'     => $items,
							'needs'     => array(
								'type'  => 'array',
								'items' => array(
									'type'       => 'object',
									'properties' => array(
										'way'    => $text,
										'label'  => $text,
										'reason' => $text,
									),
								),
							),
						),
					),
				),
				'application_passwords' => array(
					'type'       => 'object',
					'properties' => array(
						'available' => array( 'type' => 'boolean' ),
						'supported' => array( 'type' => 'boolean' ),
						'people'    => array( 'type' => 'integer' ),
					),
				),
			),
		);
	}

	/**
	 * Cloudflare security checks from the last check.
	 *
	 * @return array<string, mixed>
	 */
	public static function security_checks(): array {
		$last = SecurityChecks::last();
		return array(
			'checked'           => $last ? gmdate( 'c', (int) $last['time'] ) : null,
			'checks'            => array_map(
				static fn( $c ) => array(
					'id'       => $c['id'],
					'status'   => $c['status'],
					'title'    => $c['title'],
					'meaning'  => $c['meaning'],
					'link'     => '' !== $c['url'] && '' === $c['link'] ? $c['url'] : DashboardLinks::url( $c['link'] ),
					'fix_page' => '' !== $c['fix'] ? \Pixelated\OriginLock\Admin\FixPanel::url( $c['fix'] ) : '',
					'may_cost' => $c['may_cost'],
					'hidden'   => $c['hidden'],
				) + array_intersect_key(
					(array) \Pixelated\OriginLock\Cloudflare\FindingGuide::get( $c['guide'] ),
					array_flip( array( 'leave', 'careful', 'steps', 'undo' ) )
				),
				SecurityChecks::checks( $last )
			),
			'token_permissions' => array_map(
				static fn( $p ) => array(
					'name'     => $p['name'],
					'required' => $p['required'],
					'purpose'  => $p['purpose'],
					'status'   => $p['status'],
				),
				TokenPermissions::all()
			),
		);
	}

	/**
	 * Cloudflare activity.
	 *
	 * @return array<string, mixed>
	 */
	public static function activity(): array {
		$available = Activity::available();
		$snapshot  = $available ? Activity::refresh_if_stale() : null;
		$events    = is_array( $snapshot['events'] ?? null ) ? $snapshot['events'] : array();
		$summary   = Activity::summary( $events );
		$total     = max( 1, $summary['weight'] );
		$share     = static fn( int $w ) => round( 100 * $w / $total, 1 );
		$list      = static fn( array $rows, string $name ) => array_map(
			static fn( $row ) => array(
				$name   => $row['key'],
				'share' => $share( $row['weight'] ),
			),
			$rows
		);
		$kinds     = array();
		foreach ( BlockExplainer::kinds() as $kind => $text ) {
			$kinds[] = array(
				'kind'  => $text['label'],
				'share' => $share( (int) $summary['kinds'][ $kind ] ),
			);
		}
		return array(
			'available'     => $available,
			'domain'        => (string) ( $snapshot['zone'] ?? '' ),
			'updated'       => empty( $snapshot['fetched'] ) ? null : gmdate( 'c', (int) $snapshot['fetched'] ),
			'error'         => $available ? (string) ( $snapshot['error'] ?? '' ) : 'not_connected',
			'last_24_hours' => $snapshot['day'] ?? null,
			'last_7_days'   => $snapshot['week'] ?? null,
			'kinds'         => $summary['sampled'] ? $kinds : array(),
			'top_paths'     => $list( $summary['paths'], 'path' ),
			'top_rules'     => array_map(
				static function ( $row ) use ( $share ) {
					$context = RuleContext::of( $row['key'], $row['source'] );
					return array(
						'rule'    => $row['key'],
						'share'   => $share( $row['weight'] ),
						'meaning' => $context['text'],
						'cves'    => array_keys( $context['cves'] ),
						'links'   => array_values( $context['cves'] ? $context['cves'] : array_filter( array( $context['docs'] ) ) ),
					);
				},
				$summary['rules']
			),
			'top_countries' => $list( $summary['countries'], 'country' ),
			'top_ips'       => Activity::shows_ips() ? $list( $summary['ips'], 'ip' ) : array(),
			'top_browsers'  => $list( $summary['agents'], 'browser' ),
			'top_features'  => $list( $summary['sources'], 'feature' ),
			'latest'        => array_map(
				static fn( $e ) => array(
					'time'    => gmdate( 'c', (int) $e['time'] ),
					'action'  => BlockExplainer::action_text( (string) $e['action'] ),
					'method'  => (string) $e['method'],
					'path'    => (string) $e['path'],
					'rule'    => '' !== $e['rule'] ? (string) $e['rule'] : BlockExplainer::source_name( (string) $e['source'] ),
					'country' => (string) $e['country'],
					'ip'      => (string) ( Activity::for_reader( $e )['ip'] ?? '' ),
					'browser' => UserAgent::label( (string) ( $e['agent'] ?? '' ) ),
					'ray_id'  => (string) $e['ray'],
				),
				array_slice( $summary['latest'], 0, 10 )
			),
		);
	}

	/**
	 * Notable events that are not hidden.
	 *
	 * @return array{events: array<int, array<string, mixed>>}
	 */
	public static function notable(): array {
		$out = array();
		foreach ( NotableEvents::all() as $item ) {
			if ( $item['hidden'] ) {
				continue;
			}
			$event   = $item['event'];
			$explain = Activity::explain(
				array(
					'found' => true,
					'event' => $event,
				)
			);
			$out[]   = array(
				'title'    => NotableCard::title( $event ),
				'verdict'  => NotableCard::verdict_label( $item ),
				'why'      => $explain['headline'],
				'rule'     => $explain['rule'],
				'signs'    => array_values( array_map( static fn( $texts ) => $texts[0], array_intersect_key( NotableCard::signs(), array_filter( $item['signs'] ) ) ) ),
				'check'    => NotableCard::checks( $item ),
				'fix'      => BlockExplainer::source_fix( (string) $event['source'] ),
				'method'   => (string) $event['method'],
				'path'     => (string) $event['path'],
				'country'  => (string) $event['country'],
				'ips'      => $item['ips'],
				'browser'  => UserAgent::label( (string) ( $event['agent'] ?? '' ) ),
				'requests' => $item['count'],
				'last'     => gmdate( 'c', $item['last'] ),
				'ray_id'   => (string) $event['ray'],
			);
		}
		return array( 'events' => $out );
	}

	/**
	 * Look up a Ray ID.
	 *
	 * @param array<string, mixed>|null $input ray_id.
	 * @return array<string, mixed>|\WP_Error
	 */
	public static function lookup_ray( $input = null ) {
		$ray = is_array( $input ) ? (string) ( $input['ray_id'] ?? '' ) : '';
		return self::guard(
			static function () use ( $ray ) {
				$result  = Activity::lookup_ray( $ray );
				$verdict = Activity::explain( $result );
				return array(
					'ray_id'  => $result['ray'],
					'found'   => $result['found'],
					'verdict' => $verdict['headline'],
					'advice'  => $verdict['advice'],
					'time'    => $verdict['when'] ? gmdate( 'c', $verdict['when'] ) : null,
					'method'  => $verdict['method'],
					'path'    => $verdict['path'],
					'part'    => $result['found'] ? BlockExplainer::part_label( BlockExplainer::part( $verdict['path'] ) ) : '',
					'country' => $verdict['country'],
					'ip'      => $verdict['ip'],
					'browser' => UserAgent::label( $verdict['agent'] ),
					'rule'    => $verdict['rule'],
				);
			}
		);
	}

	/**
	 * Pause blocking.
	 *
	 * @param array<string, mixed>|null $input minutes.
	 * @return array<string, mixed>|\WP_Error
	 */
	public static function pause( $input = null ) {
		$minutes = (int) ( is_array( $input ) ? ( $input['minutes'] ?? -1 ) : -1 );
		return self::guard(
			static function () use ( $minutes ) {
				if ( ! in_array( $minutes, Pause::DURATIONS, true ) ) {
					throw new OriginLockException( 'invalid_request' );
				}
				Pause::start( $minutes );
				return self::status();
			}
		);
	}

	/**
	 * Resume blocking.
	 *
	 * @return array<string, mixed>|\WP_Error
	 */
	public static function resume() {
		return self::guard(
			static function () {
				Pause::resume( 'resumed through the Abilities API by ' . wp_get_current_user()->user_login );
				return self::status();
			}
		);
	}

	/**
	 * Turn automatic updates on or off.
	 *
	 * @param array<string, mixed> $input Input: enabled.
	 * @return array<string, mixed>|\WP_Error
	 */
	public static function set_auto_updates( $input = array() ) {
		return self::guard(
			static function () use ( $input ) {
				AutoUpdates::set( ! empty( $input['enabled'] ) );
				return self::status();
			}
		);
	}

	/**
	 * Turn .htaccess debug mode on or off.
	 *
	 * @param array<string, mixed> $input Input: enabled.
	 * @return array<string, mixed>|\WP_Error
	 */
	public static function set_htaccess_debug( $input = array() ) {
		return self::guard(
			static function () use ( $input ) {
				if ( ! empty( $input['enabled'] ) ) {
					if ( ! HtaccessDebug::applies() ) {
						throw new OriginLockException( 'htaccess_debug_not_used' );
					}
					HtaccessDebug::enable();
				} else {
					HtaccessDebug::disable( 'through the Abilities API by ' . wp_get_current_user()->user_login );
				}
				return self::status();
			}
		);
	}

	/**
	 * Rotate the key through the Cloudflare API.
	 *
	 * @return array<string, mixed>|\WP_Error
	 */
	public static function rotate_key() {
		return self::guard(
			static function () {
				if ( ! Settings::uses_key() || Settings::KEY_SOURCE_API !== Settings::get( 'key_source' ) || ! Connector::connected() ) {
					throw new OriginLockException( 'rotate_needs_api' );
				}
				KeyManager::rotate_via_api();
				return self::status();
			}
		);
	}

	/**
	 * Run an action, turning plugin errors into WP_Error with the fix steps.
	 *
	 * @param callable $action Returns the result.
	 * @return mixed|\WP_Error
	 */
	private static function guard( callable $action ) {
		try {
			return $action();
		} catch ( OriginLockException $e ) {
			$entry = ErrorCatalog::get( $e->error_code(), $e->context() );
			return new \WP_Error(
				'pxol_' . $entry['code'],
				trim( $entry['title'] . '. ' . $entry['explanation'] ),
				array(
					'status' => 400,
					'fix'    => $entry['fix'],
				)
			);
		} catch ( \Throwable $e ) {
			$id = Logger::exception( $e );
			return new \WP_Error(
				'pxol_unexpected',
				/* translators: %d: log entry number */
				sprintf( __( 'Something went wrong. The details are in the Origin Lock log (entry %d).', 'pixelated-origin-lock' ), $id ),
				array( 'status' => 500 )
			);
		}
	}

	/**
	 * Output schema shared by the status and action abilities.
	 *
	 * @return array<string, mixed>
	 */
	private static function status_schema(): array {
		$nullable_string = array( 'type' => array( 'string', 'null' ) );
		return array(
			'type'       => 'object',
			'properties' => array(
				'protected'            => array(
					'type'        => 'boolean',
					'description' => __( 'True when traffic that does not come through Cloudflare® is blocked and nothing needs attention.', 'pixelated-origin-lock' ),
				),
				'message'              => array( 'type' => 'string' ),
				'problems'             => array(
					'type'  => 'array',
					'items' => array( 'type' => 'string' ),
				),
				'mode'                 => array(
					'type' => 'string',
					'enum' => array( Settings::MODE_OFF, Settings::MODE_MONITOR, Settings::MODE_ENFORCE ),
				),
				'method'               => array(
					'type'        => 'string',
					'enum'        => array( 'key', 'ip', 'both' ),
					'description' => __( 'How Cloudflare® traffic is recognised: the secret header (key), Cloudflare® IP addresses (ip), or both checks together (both).', 'pixelated-origin-lock' ),
				),
				'blocking_in'          => array( 'type' => 'string' ),
				'paused'               => array( 'type' => 'boolean' ),
				'paused_until'         => $nullable_string,
				'emergency_switch'     => array( 'type' => 'boolean' ),
				'key'                  => array(
					'type'       => 'object',
					'properties' => array(
						'source'       => array( 'type' => 'string' ),
						'set'          => array( 'type' => 'boolean' ),
						'last_rotated' => $nullable_string,
						'rotates'      => array(
							'type'        => array( 'string', 'null' ),
							'description' => 'How often the key is changed automatically, e.g. "every day"; null when it is not.',
						),
					),
				),
				'cloudflare_connected' => array( 'type' => 'boolean' ),
				'zone'                 => array( 'type' => 'string' ),
				'blocked_last_24h'     => array( 'type' => 'integer' ),
				'htaccess_rules'       => array( 'type' => 'boolean' ),
				'auto_updates'         => array(
					'type'        => array( 'boolean', 'null' ),
					'description' => __( 'Whether Origin Lock updates itself automatically; null when the site does not allow automatic plugin updates.', 'pixelated-origin-lock' ),
				),
				'htaccess_debug_until' => array(
					'type'        => array( 'string', 'null' ),
					'format'      => 'date-time',
					'description' => __( 'When .htaccess debug mode turns itself off; null when it is off.', 'pixelated-origin-lock' ),
				),
				'managed_by'           => array(
					'type'        => 'string',
					'description' => __( 'Who may manage Origin Lock (deactivate, update, change settings), as other administrators see it.', 'pixelated-origin-lock' ),
				),
				'ip_list_date'         => array( 'type' => 'string' ),
				'connection'           => array(
					'type'       => 'object',
					'properties' => array(
						'summary'        => $nullable_string,
						'advice'         => $nullable_string,
						'ssl_mode'       => $nullable_string,
						'ssl_mode_error' => $nullable_string,
						'certificate'    => $nullable_string,
						'checked'        => $nullable_string,
					),
				),
			),
		);
	}
}
