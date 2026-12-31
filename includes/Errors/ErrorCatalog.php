<?php
/**
 * Plain-language explanations for every foreseeable problem.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock\Errors;

/**
 * Maps error codes to a title, an explanation and steps to fix it.
 *
 * Placeholders like {file} are filled from the error's context.
 */
final class ErrorCatalog {

	/**
	 * Get the entry for a code, with placeholders filled in.
	 *
	 * @param string               $code    Error code.
	 * @param array<string, mixed> $context Placeholder values.
	 * @return array{code: string, title: string, explanation: string, fix: string[], severity: string, link: string, technical: array<string, string>}
	 */
	public static function get( string $code, array $context = array() ): array {
		$all   = self::entries();
		$entry = $all[ $code ] ?? $all['unknown'];

		$replace = array();
		foreach ( $context as $key => $value ) {
			if ( is_scalar( $value ) ) {
				$replace[ '{' . $key . '}' ] = (string) $value;
			} elseif ( is_array( $value ) && array_is_list( $value ) ) {
				$replace[ '{' . $key . '}' ] = implode( ', ', array_map( 'strval', array_filter( $value, 'is_scalar' ) ) );
			}
		}

		return array(
			'code'        => isset( $all[ $code ] ) ? $code : 'unknown',
			'title'       => strtr( $entry['title'], $replace ),
			'explanation' => strtr( $entry['explanation'], $replace ),
			'fix'         => array_map(
				static function ( $step ) use ( $replace ) {
					return strtr( $step, $replace );
				},
				$entry['fix']
			),
			'severity'    => $entry['severity'],
			'link'        => (string) ( $entry['link'] ?? '' ),
			'recheck'     => ! empty( $entry['recheck'] ),
			'technical'   => self::technical( $context ),
		);
	}

	/**
	 * The raw facts behind an error (what was asked, what came back), shown
	 * under "Technical details". Secrets are never put in error context.
	 *
	 * @param array<string, mixed> $context Error context.
	 * @return array<string, string> Label => value.
	 */
	public static function technical( array $context ): array {
		$labels = array(
			'request' => __( 'Request', 'pixelated-origin-lock' ),
			'status'  => __( 'HTTP status', 'pixelated-origin-lock' ),
			'detail'  => __( 'Message received', 'pixelated-origin-lock' ),
			'tried'   => __( 'Names looked up', 'pixelated-origin-lock' ),
			'visible' => __( 'Domains this token can see', 'pixelated-origin-lock' ),
			'host'    => __( 'Hostname', 'pixelated-origin-lock' ),
			'file'    => __( 'File', 'pixelated-origin-lock' ),
			'dir'     => __( 'Folder', 'pixelated-origin-lock' ),
		);
		$out    = array();
		foreach ( $labels as $key => $label ) {
			if ( ! isset( $context[ $key ] ) || '' === $context[ $key ] ) {
				continue;
			}
			$value         = $context[ $key ];
			$out[ $label ] = is_array( $value ) ? implode( ', ', array_map( 'strval', array_filter( $value, 'is_scalar' ) ) ) : (string) $value;
		}
		return $out;
	}

	/**
	 * Whether a code exists.
	 *
	 * @param string $code Error code.
	 */
	public static function has( string $code ): bool {
		return isset( self::entries()[ $code ] );
	}

	/**
	 * All codes.
	 *
	 * @return string[]
	 */
	public static function codes(): array {
		return array_keys( self::entries() );
	}

	/**
	 * The catalogue.
	 *
	 * @return array<string, array{title: string, explanation: string, fix: string[], severity: string}>
	 */
	private static function entries(): array {
		return array(
			// Network egress.
			'no_egress'                    => array(
				'severity'    => 'warning',
				'title'       => __( 'Your server could not reach the internet', 'pixelated-origin-lock' ),
				'explanation' => __( 'The plugin tried to contact {host} and could not connect. Some hosts block outgoing connections from websites. Without them, the plugin cannot download the Cloudflare® IP list, use the Cloudflare® API or test your setup automatically. Everything else still works, but you will need to fill in some details by hand.', 'pixelated-origin-lock' ),
				'fix'         => array(
					__( 'Ask your host to allow outgoing HTTPS (port 443) connections to api.cloudflare.com and www.cloudflare.com.', 'pixelated-origin-lock' ),
					__( 'If you manage the server, check firewall rules (for example CSF, iptables or a cloud security group) for outgoing traffic.', 'pixelated-origin-lock' ),
					__( 'Meanwhile, use the manual key option: it does not need outgoing connections.', 'pixelated-origin-lock' ),
				),
			),
			'egress_blocked_by_wordpress'  => array(
				'severity'    => 'warning',
				'title'       => __( 'WordPress is set to block outgoing connections', 'pixelated-origin-lock' ),
				'explanation' => __( 'Your wp-config.php defines WP_HTTP_BLOCK_EXTERNAL, which stops WordPress from contacting {host}.', 'pixelated-origin-lock' ),
				'fix'         => array(
					__( 'Add this line to wp-config.php, above "That\'s all, stop editing": define( \'WP_ACCESSIBLE_HOSTS\', \'api.cloudflare.com,www.cloudflare.com\' );', 'pixelated-origin-lock' ),
					__( 'If WP_ACCESSIBLE_HOSTS already exists, add those two hostnames to its list instead.', 'pixelated-origin-lock' ),
				),
			),
			'dns_failure'                  => array(
				'severity'    => 'warning',
				'title'       => __( 'Your server could not look up {host}', 'pixelated-origin-lock' ),
				'explanation' => __( 'The server\'s DNS lookup for {host} failed, so it could not connect. This is usually a temporary DNS problem on the server, or outgoing DNS is blocked.', 'pixelated-origin-lock' ),
				'fix'         => array(
					__( 'Wait a few minutes and try again.', 'pixelated-origin-lock' ),
					__( 'If it keeps happening, ask your host to check the server\'s DNS resolver settings.', 'pixelated-origin-lock' ),
				),
			),
			'connection_timeout'           => array(
				'severity'    => 'warning',
				'title'       => __( 'The connection to {host} timed out', 'pixelated-origin-lock' ),
				'explanation' => __( 'Your server started connecting to {host} but got no answer in time. A firewall silently dropping the traffic, or a slow network, usually causes this.', 'pixelated-origin-lock' ),
				'fix'         => array(
					__( 'Try again in a few minutes.', 'pixelated-origin-lock' ),
					__( 'If it keeps happening, ask your host whether outgoing HTTPS connections are allowed.', 'pixelated-origin-lock' ),
				),
			),
			'ssl_failure'                  => array(
				'severity'    => 'warning',
				'title'       => __( 'A secure connection to {host} could not be made', 'pixelated-origin-lock' ),
				'explanation' => __( 'Your server reached {host} but could not verify its security certificate. The server\'s list of trusted certificates (CA bundle) is usually out of date, or something on the network is intercepting HTTPS traffic.', 'pixelated-origin-lock' ),
				'fix'         => array(
					__( 'Ask your host to update the server\'s CA certificates and OpenSSL.', 'pixelated-origin-lock' ),
					__( 'Make sure WordPress itself is up to date, as it ships its own certificate list.', 'pixelated-origin-lock' ),
				),
			),
			'http_error'                   => array(
				'severity'    => 'warning',
				'title'       => __( 'The request to {host} failed', 'pixelated-origin-lock' ),
				'explanation' => __( 'Your server could not complete a request to {host}. The error reported was: {detail}', 'pixelated-origin-lock' ),
				'fix'         => array(
					__( 'Try again in a few minutes.', 'pixelated-origin-lock' ),
					__( 'If it keeps happening, send the log entry for this error to your host or developer.', 'pixelated-origin-lock' ),
				),
			),

			// Cloudflare API.
			'fix_token_needed'             => array(
				'severity'    => 'warning',
				'title'       => __( 'Changing this needs a temporary token', 'pixelated-origin-lock' ),
				'explanation' => __( 'The saved token can only read this setting. The temporary token is missing, or its hour is over. Nothing was changed.', 'pixelated-origin-lock' ),
				'fix'         => array(
					__( 'Paste a temporary token under "Give access for an hour" and try again.', 'pixelated-origin-lock' ),
				),
			),
			'fix_token_refused'            => array(
				'link'        => \Pixelated\OriginLock\Cloudflare\DashboardLinks::API_TOKENS,
				'severity'    => 'warning',
				'title'       => __( 'Cloudflare® did not accept the temporary token', 'pixelated-origin-lock' ),
				'explanation' => __( 'The token may have been copied incompletely, have expired, or lack the permission or the domain. Nothing was changed.', 'pixelated-origin-lock' ),
				'fix'         => array(
					__( 'Check that the token has the permission DNS & Zones > Zone Settings > Edit.', 'pixelated-origin-lock' ),
					__( 'Under Policies, make sure it includes the domain {zone} ("Include", "Specific zone").', 'pixelated-origin-lock' ),
					__( 'Create a new token with the link on this page and paste it again.', 'pixelated-origin-lock' ),
				),
			),
			'fix_expired'                  => array(
				'severity'    => 'warning',
				'title'       => __( 'There is nothing prepared to change any more', 'pixelated-origin-lock' ),
				'explanation' => __( 'What you prepared is kept for half an hour. Nothing was changed.', 'pixelated-origin-lock' ),
				'fix'         => array(
					__( 'Open the check again and choose "Review the change".', 'pixelated-origin-lock' ),
				),
			),
			'fix_changed'                  => array(
				'severity'    => 'warning',
				'title'       => __( 'The setting was changed in Cloudflare® in the meantime', 'pixelated-origin-lock' ),
				'explanation' => __( 'It is no longer what the preview showed, so nothing was changed.', 'pixelated-origin-lock' ),
				'fix'         => array(
					__( 'Look at the setting as it is now and review the change again.', 'pixelated-origin-lock' ),
				),
			),
			'fix_changed_since'            => array(
				'severity'    => 'warning',
				'title'       => __( 'This cannot be undone from here any more', 'pixelated-origin-lock' ),
				'explanation' => __( 'The setting was changed in Cloudflare® after Origin Lock changed it. To avoid losing that change, nothing was put back.', 'pixelated-origin-lock' ),
				'fix'         => array(
					__( 'Change the setting in Cloudflare® yourself if you still want to.', 'pixelated-origin-lock' ),
				),
			),
			'fix_not_needed'               => array(
				'severity'    => 'info',
				'title'       => __( 'There is nothing to change', 'pixelated-origin-lock' ),
				'explanation' => __( 'Cloudflare® already has this setting. Its finding goes away once Cloudflare® checks the domain again, which can take a week.', 'pixelated-origin-lock' ),
				'fix'         => array(
					__( 'Choose "Check now" under Origin Lock > Checks to read the settings again.', 'pixelated-origin-lock' ),
				),
			),
			'fix_not_editable'             => array(
				'severity'    => 'warning',
				'title'       => __( 'Your Cloudflare® plan does not allow this change', 'pixelated-origin-lock' ),
				'explanation' => __( 'Cloudflare® says this setting cannot be changed on the plan the domain has. Nothing was changed.', 'pixelated-origin-lock' ),
				'fix'         => array(
					__( 'Leave the setting as it is and hide the check.', 'pixelated-origin-lock' ),
				),
			),
			'fix_https_not_ready'          => array(
				'severity'    => 'warning',
				'title'       => __( 'The site is not ready for Always Use HTTPS', 'pixelated-origin-lock' ),
				'explanation' => __( '{problem} Turning it on now could make the site unreachable, so nothing was changed.', 'pixelated-origin-lock' ),
				'fix'         => array(
					__( 'Make sure the site works on its https:// address, then try again.', 'pixelated-origin-lock' ),
					__( 'If you are sure it works, turn the setting on in Cloudflare® yourself.', 'pixelated-origin-lock' ),
				),
			),
			'fix_security_txt_invalid'     => array(
				'severity'    => 'warning',
				'title'       => __( 'The security.txt file needs a correction', 'pixelated-origin-lock' ),
				'explanation' => __( '{problem}', 'pixelated-origin-lock' ),
				'fix'         => array(
					__( 'Correct it below. What you filled in is still there.', 'pixelated-origin-lock' ),
				),
			),
			'cf_token_missing'             => array(
				'severity'    => 'warning',
				'title'       => __( 'No Cloudflare® API token has been saved', 'pixelated-origin-lock' ),
				'explanation' => __( 'Automatic key management needs a Cloudflare® API token, so the plugin can create and update the header rule in your Cloudflare® account.', 'pixelated-origin-lock' ),
				'fix'         => array(
					__( 'Create a token as described in the setup steps and paste it into Settings > Key and Cloudflare®.', 'pixelated-origin-lock' ),
					__( 'Or switch to the manual key option.', 'pixelated-origin-lock' ),
				),
			),
			'cf_token_unreadable'          => array(
				'severity'    => 'error',
				'title'       => __( 'The saved Cloudflare® API token can no longer be read', 'pixelated-origin-lock' ),
				'explanation' => __( 'The token is stored encrypted with your site\'s security keys (the salts in wp-config.php). Those keys appear to have changed, so the saved token cannot be decrypted. Your current key keeps working, but it cannot be changed.', 'pixelated-origin-lock' ),
				'fix'         => array(
					__( 'Paste your Cloudflare® API token again in Settings > Key and Cloudflare®.', 'pixelated-origin-lock' ),
				),
			),
			'cf_token_invalid'             => array(
				'link'        => \Pixelated\OriginLock\Cloudflare\DashboardLinks::API_TOKENS,
				'severity'    => 'error',
				'title'       => __( 'Cloudflare® did not accept the API token', 'pixelated-origin-lock' ),
				'explanation' => __( 'Cloudflare® says the API token is not valid. It may have been mistyped, deleted, or have expired.', 'pixelated-origin-lock' ),
				'fix'         => array(
					__( 'In the Cloudflare® dashboard, go to My Profile, then API Tokens, and check that the token still exists and is active.', 'pixelated-origin-lock' ),
					__( 'Copy the token again (or roll it to get a new value) and paste it into Settings > Key and Cloudflare®.', 'pixelated-origin-lock' ),
					__( 'Make sure you are pasting an API Token, not the Global API Key. The Global API Key is not accepted, for your safety.', 'pixelated-origin-lock' ),
				),
			),
			'cf_token_ip_restricted'       => array(
				'link'        => \Pixelated\OriginLock\Cloudflare\DashboardLinks::API_TOKENS,
				'severity'    => 'error',
				'title'       => __( 'Cloudflare® refused the token from this server\'s IP address', 'pixelated-origin-lock' ),
				'explanation' => __( 'The API token has an IP address restriction, and this server\'s outgoing address ({ip}) is not on the allowed list.', 'pixelated-origin-lock' ),
				'fix'         => array(
					__( 'Edit the token in Cloudflare® (My Profile, then API Tokens) and add {ip} under "Client IP address filtering".', 'pixelated-origin-lock' ),
				),
			),
			'cf_permission_denied'         => array(
				'link'        => \Pixelated\OriginLock\Cloudflare\DashboardLinks::API_TOKENS,
				'severity'    => 'error',
				'title'       => __( 'The API token does not have the permissions it needs', 'pixelated-origin-lock' ),
				'explanation' => __( 'Cloudflare® accepted the token but refused this action ({action}). The token is missing a permission or is not allowed to manage this domain.', 'pixelated-origin-lock' ),
				'fix'         => array(
					__( 'Edit the token in Cloudflare® (My Profile, then API Tokens).', 'pixelated-origin-lock' ),
					__( 'Under Permissions, make sure it has: Rules & Configuration > Transform Rules > Edit, and DNS & Zones > Zone > Read.', 'pixelated-origin-lock' ),
					__( 'Under Policies, make sure the policy includes the domain {zone} ("Include", "Specific zone").', 'pixelated-origin-lock' ),
				),
			),
			'cf_zone_not_found'            => array(
				'severity'    => 'error',
				'title'       => __( 'This domain was not found in your Cloudflare® account', 'pixelated-origin-lock' ),
				'explanation' => __( 'The token works, but none of the domains it can see match {host} (looked up: {tried}). Domains the token can see: {visible}.', 'pixelated-origin-lock' ),
				'fix'         => array(
					__( 'If this site\'s domain is not in that list, edit the token in Cloudflare® and add it to the policy under Policies ("Add more", then "Include", "Specific zone" and your domain).', 'pixelated-origin-lock' ),
					__( 'Check that the domain is added to this Cloudflare® account and its nameservers point to Cloudflare®.', 'pixelated-origin-lock' ),
				),
			),
			'cf_token_sees_no_zones'       => array(
				'link'        => \Pixelated\OriginLock\Cloudflare\DashboardLinks::API_TOKENS,
				'severity'    => 'error',
				'title'       => __( 'The token works, but cannot see any domains', 'pixelated-origin-lock' ),
				'explanation' => __( 'Cloudflare® accepted the token, but it returned no domains at all (looked up: {tried}). This almost always means the token is missing the "DNS & Zones > Zone > Read" permission, or its policy does not include this domain.', 'pixelated-origin-lock' ),
				'fix'         => array(
					__( 'Edit the token in Cloudflare® (API Tokens > the token > Edit).', 'pixelated-origin-lock' ),
					__( 'Under Permissions, make sure it has DNS & Zones > Zone > Read and Rules & Configuration > Transform Rules > Edit (DNS & Zones > Zone Settings > Read is optional).', 'pixelated-origin-lock' ),
					__( 'Under Policies, choose "Include", "Specific zone" and this domain, then save. The token value does not change, so try again here.', 'pixelated-origin-lock' ),
				),
			),
			'cf_rate_limited'              => array(
				'severity'    => 'warning',
				'title'       => __( 'Cloudflare® asked the plugin to slow down', 'pixelated-origin-lock' ),
				'explanation' => __( 'Too many requests were sent to the Cloudflare® API in a short time. Nothing is broken; the plugin will try again automatically.', 'pixelated-origin-lock' ),
				'fix'         => array(
					__( 'Wait a few minutes before trying again.', 'pixelated-origin-lock' ),
				),
			),
			'cf_api_unavailable'           => array(
				'severity'    => 'warning',
				'title'       => __( 'The Cloudflare® API is having problems', 'pixelated-origin-lock' ),
				'explanation' => __( 'Cloudflare® returned a server error (HTTP {status}). This is on the Cloudflare® side and is usually brief. Your current key keeps working.', 'pixelated-origin-lock' ),
				'fix'         => array(
					__( 'Check https://www.cloudflarestatus.com for incidents, then try again later. Automatic tasks will retry on their own.', 'pixelated-origin-lock' ),
				),
			),
			'cf_analytics_permission'      => array(
				'link'        => 'permissions',
				'severity'    => 'warning',
				'title'       => __( 'The API token cannot read the Cloudflare® analytics', 'pixelated-origin-lock' ),
				'explanation' => __( 'Blocking is not affected. To show what Cloudflare® blocked and to look up Ray ID™ values, the token needs the optional Analytics & Logs > Analytics > Read permission, which only lets it read.', 'pixelated-origin-lock' ),
				'fix'         => array(
					__( 'Add the Analytics & Logs > Analytics > Read permission to the token. The link below shows how, step by step.', 'pixelated-origin-lock' ),
				),
			),
			'ray_id_invalid'               => array(
				'severity'    => 'warning',
				'title'       => __( 'That does not look like a Ray ID™', 'pixelated-origin-lock' ),
				'explanation' => __( 'A Ray ID™ is 16 letters and numbers, such as 8f2a1b3c4d5e6f70, sometimes followed by a dash and a three-letter location (8f2a1b3c4d5e6f70-SYD). Cloudflare® shows it at the bottom of its error and block pages.', 'pixelated-origin-lock' ),
				'fix'         => array(
					__( 'Ask the person who was blocked for the Ray ID™ at the bottom of the page they saw, or a screenshot of it, and paste it again.', 'pixelated-origin-lock' ),
				),
			),
			'cf_api_error'                 => array(
				'severity'    => 'error',
				'title'       => __( 'Cloudflare® returned an error', 'pixelated-origin-lock' ),
				'explanation' => __( 'Cloudflare® refused the request ({action}) with this message: {detail}', 'pixelated-origin-lock' ),
				'fix'         => array(
					__( 'Check the message above. If it mentions a plan limit (for example the number of Transform Rules), remove an unused rule in Cloudflare® and try again.', 'pixelated-origin-lock' ),
					__( 'If you are not sure, send the log entry for this error to your developer.', 'pixelated-origin-lock' ),
				),
			),
			'cf_unexpected_response'       => array(
				'severity'    => 'error',
				'title'       => __( 'Cloudflare® sent a response the plugin did not understand', 'pixelated-origin-lock' ),
				'explanation' => __( 'The reply to "{action}" was not in the expected format. A proxy or firewall between your server and Cloudflare® may be changing the response.', 'pixelated-origin-lock' ),
				'fix'         => array(
					__( 'Try again. If it keeps happening, ask your host whether outgoing traffic passes through a proxy.', 'pixelated-origin-lock' ),
				),
			),
			'cf_rule_sync_failed'          => array(
				'link'        => \Pixelated\OriginLock\Cloudflare\DashboardLinks::TRANSFORM_RULES,
				'severity'    => 'error',
				'title'       => __( 'The key could not be updated in Cloudflare®', 'pixelated-origin-lock' ),
				'explanation' => __( 'The plugin created a new key but could not save it to your Cloudflare® header rule. To keep your site online, it kept the old key. Nothing needs to be done straight away; it will try again within the hour.', 'pixelated-origin-lock' ),
				'fix'         => array(
					__( 'Look at the log for the Cloudflare® error that caused this.', 'pixelated-origin-lock' ),
					__( 'If the API token was changed or deleted, save a working token in Settings > Key and Cloudflare®.', 'pixelated-origin-lock' ),
				),
			),
			'rotation_failing'             => array(
				'severity'    => 'error',
				'title'       => __( 'The key could not be changed automatically', 'pixelated-origin-lock' ),
				'explanation' => __( 'The key has not been changed for {hours} hours because Cloudflare® updates keep failing. Your site is still protected by the current key, but it is no longer being changed as often as you chose.', 'pixelated-origin-lock' ),
				'fix'         => array(
					__( 'Check the Cloudflare® API errors in the log.', 'pixelated-origin-lock' ),
					__( 'Use "Run connection check" in Settings > Key and Cloudflare® to confirm the token still works.', 'pixelated-origin-lock' ),
				),
			),

			// Cloudflare IP list.
			'ip_list_fetch_failed'         => array(
				'severity'    => 'warning',
				'title'       => __( 'The Cloudflare® IP address list could not be downloaded', 'pixelated-origin-lock' ),
				'explanation' => __( 'The plugin keeps a built-in copy of the Cloudflare® IP list from {bundled_date} and tries to refresh it weekly. The latest download failed, so it is still using the copy from {source_date}. Cloudflare® rarely changes this list, so this is not urgent.', 'pixelated-origin-lock' ),
				'fix'         => array(
					__( 'If your server cannot make outgoing connections, see the related message about internet access.', 'pixelated-origin-lock' ),
					__( 'Otherwise it will retry automatically. You can also press "Refresh now".', 'pixelated-origin-lock' ),
				),
			),
			'ip_list_invalid'              => array(
				'severity'    => 'warning',
				'title'       => __( 'The downloaded Cloudflare® IP list looked wrong and was not used', 'pixelated-origin-lock' ),
				'explanation' => __( 'The list from Cloudflare® failed a safety check ({detail}). To avoid accidentally blocking real visitors, the plugin kept using its previous list.', 'pixelated-origin-lock' ),
				'fix'         => array(
					__( 'No action needed. If this repeats for more than a week, contact the plugin developer.', 'pixelated-origin-lock' ),
				),
			),
			'ip_list_large_change'         => array(
				'severity'    => 'warning',
				'title'       => __( 'The Cloudflare® IP list changed a lot and needs your approval', 'pixelated-origin-lock' ),
				'explanation' => __( 'The newly downloaded list differs from the current one by more than half ({removed} ranges removed, {added} added). That is unusual, so the plugin has not applied it automatically.', 'pixelated-origin-lock' ),
				'fix'         => array(
					__( 'Compare the new list with https://www.cloudflare.com/ips/. If it matches, press "Accept new IP list".', 'pixelated-origin-lock' ),
				),
			),

			// Detection.
			'not_behind_cloudflare'        => array(
				'link'        => \Pixelated\OriginLock\Cloudflare\DashboardLinks::DNS,
				'recheck'     => true,
				'severity'    => 'warning',
				'title'       => __( 'This site does not appear to be behind Cloudflare®', 'pixelated-origin-lock' ),
				'explanation' => __( 'None of the checks found Cloudflare® in front of this site: requests have no Cloudflare® headers and the domain does not resolve to Cloudflare®. If you turn blocking on now, everyone (including you) will be blocked.', 'pixelated-origin-lock' ),
				'fix'         => array(
					__( 'In the Cloudflare® dashboard, open DNS and make sure the records for this site show an orange cloud ("Proxied").', 'pixelated-origin-lock' ),
					__( 'If you have just changed nameservers, wait for the change to take effect (up to 24 hours), then press "Validate your changes".', 'pixelated-origin-lock' ),
				),
			),
			'detection_inconclusive'       => array(
				'recheck'     => true,
				'severity'    => 'info',
				'title'       => __( 'Some checks could not be completed', 'pixelated-origin-lock' ),
				'explanation' => __( 'The plugin could not run every automatic check ({detail}). It will rely on the checks that did work, plus what you confirm in setup.', 'pixelated-origin-lock' ),
				'fix'         => array(
					__( 'Open this page through your normal domain (through Cloudflare®), then press "Validate your changes".', 'pixelated-origin-lock' ),
				),
			),
			'server_ip_not_found'          => array(
				'severity'    => 'warning',
				'title'       => __( 'The server\'s own IP address could not be detected', 'pixelated-origin-lock' ),
				'explanation' => __( 'Your server sometimes needs to call itself (for scheduled tasks, backups and health checks). Those calls do not come through Cloudflare®, so the server\'s own address must be allowed. None could be detected automatically.', 'pixelated-origin-lock' ),
				'fix'         => array(
					__( 'Find the server\'s IP address in your hosting control panel (often on the main dashboard), and add it under Settings > Server addresses.', 'pixelated-origin-lock' ),
				),
			),

			// .htaccess.
			'htaccess_unsupported_server'  => array(
				'severity'    => 'info',
				'title'       => __( 'Your web server does not use .htaccess files', 'pixelated-origin-lock' ),
				'explanation' => __( 'This site runs on {server}, which ignores .htaccess files. The plugin will block requests inside WordPress instead.', 'pixelated-origin-lock' ),
				'fix'         => array(
					__( 'Use the WordPress option. For stronger protection on Nginx, ask your host to add the rules shown in Settings > .htaccess.', 'pixelated-origin-lock' ),
				),
			),
			'htaccess_not_writable'        => array(
				'severity'    => 'error',
				'title'       => __( 'The plugin is not allowed to change your .htaccess file', 'pixelated-origin-lock' ),
				'explanation' => __( 'The file {file} cannot be changed by WordPress. The plugin tried to adjust its permissions temporarily but the server did not allow that. The file is probably owned by a different system user than the one WordPress runs as.', 'pixelated-origin-lock' ),
				'fix'         => array(
					__( 'In your hosting file manager or FTP program, set the permissions of .htaccess to 644 (or 664), then try again.', 'pixelated-origin-lock' ),
					__( 'If that does not help, ask your host to make the file owned by the same user PHP runs as ({php_user}).', 'pixelated-origin-lock' ),
					__( 'Or copy the rules shown below and paste them at the very top of .htaccess yourself.', 'pixelated-origin-lock' ),
					__( 'Or use the WordPress option instead of .htaccess.', 'pixelated-origin-lock' ),
				),
			),
			'htaccess_dir_not_writable'    => array(
				'severity'    => 'error',
				'title'       => __( 'The .htaccess file does not exist and cannot be created', 'pixelated-origin-lock' ),
				'explanation' => __( 'There is no .htaccess file in {dir}, and WordPress is not allowed to create files in that folder.', 'pixelated-origin-lock' ),
				'fix'         => array(
					__( 'Create an empty file called .htaccess in that folder with your file manager or FTP, set its permissions to 644, and try again.', 'pixelated-origin-lock' ),
				),
			),
			'htaccess_write_failed'        => array(
				'severity'    => 'error',
				'title'       => __( 'Writing to .htaccess failed', 'pixelated-origin-lock' ),
				'explanation' => __( 'The file looked writable, but saving the changes failed ({detail}). The disk may be full, or another process may have locked the file.', 'pixelated-origin-lock' ),
				'fix'         => array(
					__( 'Check your hosting account\'s disk usage.', 'pixelated-origin-lock' ),
					__( 'Try again in a minute.', 'pixelated-origin-lock' ),
				),
			),
			'htaccess_verify_failed'       => array(
				'severity'    => 'error',
				'title'       => __( 'The .htaccess change did not stick', 'pixelated-origin-lock' ),
				'explanation' => __( 'After saving, the plugin read the file back and the rules were not there as written. Another plugin or the host may rewrite .htaccess.', 'pixelated-origin-lock' ),
				'fix'         => array(
					__( 'Check whether a security or caching plugin manages .htaccess, and turn off that feature or use the WordPress option instead.', 'pixelated-origin-lock' ),
				),
			),
			'htaccess_block_incomplete'    => array(
				'severity'    => 'error',
				'title'       => __( 'The end of the Origin Lock rules is missing from .htaccess', 'pixelated-origin-lock' ),
				'explanation' => __( 'The plugin found the line that starts its rules, but not the line that ends them, so it cannot tell which lines are its own. The leftover rules may still block visitors. Something else has probably edited the file.', 'pixelated-origin-lock' ),
				'fix'         => array(
					__( 'Open {file} and delete the Origin Lock rules by hand, starting at the line "# BEGIN force all traffic through Cloudflare". Settings > .htaccess shows exactly what they look like.', 'pixelated-origin-lock' ),
				),
			),
			'htaccess_self_test_failed'    => array(
				'severity'    => 'critical',
				'title'       => __( 'The new rules blocked your own site, so they were removed', 'pixelated-origin-lock' ),
				'explanation' => __( 'After adding the rules, the plugin tested your site through Cloudflare® and got "{status}" back instead of a normal page. To keep your site online, the original .htaccess was put back straight away.', 'pixelated-origin-lock' ),
				'fix'         => array(
					__( 'For the secret header method: check that the Cloudflare® header rule is deployed and that the header name and key match exactly.', 'pixelated-origin-lock' ),
					__( 'For the IP address method: press "Check now" under Origin Lock > Checks; your server may be replacing the Cloudflare® address with the visitor\'s.', 'pixelated-origin-lock' ),
					__( 'Try monitor mode first: it logs what would be blocked without blocking anything.', 'pixelated-origin-lock' ),
				),
			),
			'htaccess_rules_not_applied'   => array(
				'severity'    => 'warning',
				'title'       => __( 'Your server seems to be ignoring the .htaccess rules', 'pixelated-origin-lock' ),
				'explanation' => __( 'A request that the .htaccess rules should have blocked reached WordPress (from {ip}). WordPress blocked it as a backup, but static files such as images are not protected. Apache\'s "AllowOverride" setting may be turned off, or mod_rewrite may be missing.', 'pixelated-origin-lock' ),
				'fix'         => array(
					__( 'Ask your host to confirm that .htaccess files are enabled (AllowOverride All) and mod_rewrite is installed.', 'pixelated-origin-lock' ),
					__( 'On OpenLiteSpeed, rules from .htaccess are only read when "Auto Load from .htaccess" is enabled, and need a server restart.', 'pixelated-origin-lock' ),
				),
			),
			'htaccess_conflicting_require' => array(
				'severity'    => 'warning',
				'title'       => __( 'Another rule in .htaccess may cancel the IP restriction', 'pixelated-origin-lock' ),
				'explanation' => __( 'Your .htaccess already contains "{line}". Apache combines access rules, so this can let everyone in regardless of the Cloudflare® IP list.', 'pixelated-origin-lock' ),
				'fix'         => array(
					__( 'Use the secret header (key) method, which is not affected.', 'pixelated-origin-lock' ),
					__( 'Or ask your developer whether that line is needed.', 'pixelated-origin-lock' ),
				),
			),
			'htaccess_ip_unsupported'      => array(
				'severity'    => 'info',
				'title'       => __( 'The IP address method cannot be used in .htaccess on this server', 'pixelated-origin-lock' ),
				'explanation' => __( '{server} only supports rewrite rules in .htaccess, not the "Require ip" rules the IP address method needs.', 'pixelated-origin-lock' ),
				'fix'         => array(
					__( 'Use the secret header (key) method in .htaccess, or the IP address method in WordPress.', 'pixelated-origin-lock' ),
				),
			),
			'htaccess_ip_rewritten'        => array(
				'severity'    => 'info',
				'title'       => __( 'The IP address method on its own cannot be used in .htaccess on this server', 'pixelated-origin-lock' ),
				'explanation' => __( 'Your server replaces the Cloudflare® address with the visitor\'s before .htaccess rules run, so .htaccess cannot check it. WordPress can, because the server keeps the original address for PHP.', 'pixelated-origin-lock' ),
				'fix'         => array(
					__( 'Use both checks: .htaccess checks the secret header for every file, and WordPress checks the header and the IP address.', 'pixelated-origin-lock' ),
					__( 'Or block in WordPress instead of .htaccess.', 'pixelated-origin-lock' ),
				),
			),
			'protection_paused'            => array(
				'severity'    => 'warning',
				'title'       => __( 'Blocking is paused', 'pixelated-origin-lock' ),
				'explanation' => __( 'Requests that do not come through Cloudflare® are allowed {until}. They are logged so you can see what would have been blocked.', 'pixelated-origin-lock' ),
				'fix'         => array(
					__( 'Press "Resume blocking" on the Origin Lock dashboard when you have finished.', 'pixelated-origin-lock' ),
				),
			),
			'rotate_needs_api'             => array(
				'severity'    => 'info',
				'title'       => __( 'The key can only be changed here when Cloudflare® is connected', 'pixelated-origin-lock' ),
				'explanation' => __( 'Changing the key also has to update the header rule in Cloudflare®. That only happens automatically when the plugin uses the secret header method with an automatic key and is connected to the Cloudflare® API.', 'pixelated-origin-lock' ),
				'fix'         => array(
					__( 'To change a key you manage by hand, use "Create a new key" in Settings > Key and Cloudflare® and paste the new key into the header rule in Cloudflare®.', 'pixelated-origin-lock' ),
					__( 'Or connect the Cloudflare® API in Settings > Key and Cloudflare® so the key is changed automatically.', 'pixelated-origin-lock' ),
				),
			),
			'pause_not_enforcing'          => array(
				'severity'    => 'info',
				'title'       => __( 'Blocking is not on, so there is nothing to pause', 'pixelated-origin-lock' ),
				'explanation' => __( 'Pausing only applies while protection is turned on (blocking).', 'pixelated-origin-lock' ),
				'fix'         => array(
					__( 'In monitor mode, or when protection is off, nothing is blocked, so no pause is needed.', 'pixelated-origin-lock' ),
				),
			),
			'htaccess_repaired'            => array(
				'severity'    => 'warning',
				'title'       => __( 'The .htaccess rules were removed or changed, and have been restored', 'pixelated-origin-lock' ),
				'explanation' => __( 'At {time} the plugin found that its rules in {file} were missing or had been edited, so it put them back. The people who manage this plugin were sent an email.', 'pixelated-origin-lock' ),
				'fix'         => array(
					__( 'Check whether another plugin (for example a security or caching plugin), your host or a deployment tool rewrites .htaccess, and stop it from removing the lines from "# BEGIN force all traffic through Cloudflare" to "# END force all traffic through Cloudflare".', 'pixelated-origin-lock' ),
					__( 'If you meant to turn the protection off, choose "Off" under "Change mode" on the Origin Lock dashboard instead of editing the file.', 'pixelated-origin-lock' ),
					__( 'To see what changed, turn on ".htaccess debug mode" in Origin Lock > Settings > .htaccess: the next alert email includes a copy of the file as it was before the fix.', 'pixelated-origin-lock' ),
					__( 'Dismiss this message once you have checked.', 'pixelated-origin-lock' ),
				),
			),
			'htaccess_debug_on'            => array(
				'severity'    => 'warning',
				'title'       => __( '.htaccess debug mode is on', 'pixelated-origin-lock' ),
				'explanation' => __( 'Emails about restored .htaccess rules include a copy of the file as it was before the fix. Origin Lock\'s keys are removed from the copy, but other settings in the file are sent as they are, so keep this on only while you look for the cause. It turns itself off on {until}.', 'pixelated-origin-lock' ),
				'fix'         => array(
					__( 'Once you have found what changes .htaccess, turn it off in Origin Lock > Settings > .htaccess.', 'pixelated-origin-lock' ),
				),
			),
			'htaccess_debug_not_used'      => array(
				'severity'    => 'warning',
				'title'       => __( '.htaccess debug mode is not used with these settings', 'pixelated-origin-lock' ),
				'explanation' => __( 'Blocking happens inside WordPress, so the plugin does not write or restore .htaccess, and there is nothing to attach.', 'pixelated-origin-lock' ),
				'fix'         => array(
					__( 'Leave it off. It only helps when blocking is done in .htaccess (Settings > Method).', 'pixelated-origin-lock' ),
				),
			),
			'htaccess_backup_missing'      => array(
				'severity'    => 'error',
				'title'       => __( 'No .htaccess backup is available', 'pixelated-origin-lock' ),
				'explanation' => __( 'There is no saved copy of your .htaccess file to restore.', 'pixelated-origin-lock' ),
				'fix'         => array(
					__( 'To remove the Origin Lock rules, choose "Off" under "Change mode" on the Origin Lock dashboard. That removes only the Origin Lock rules and leaves the rest of the file alone.', 'pixelated-origin-lock' ),
				),
			),

			// Activation checks.
			'key_missing'                  => array(
				'severity'    => 'error',
				'title'       => __( 'No key has been created yet', 'pixelated-origin-lock' ),
				'explanation' => __( 'The secret header method needs a key that Cloudflare® adds to every request.', 'pixelated-origin-lock' ),
				'fix'         => array(
					__( 'Create a key in Settings > Key and Cloudflare® (or let the plugin create one through the Cloudflare® API), add it to Cloudflare®, then try again.', 'pixelated-origin-lock' ),
				),
			),
			'key_not_received'             => array(
				'link'        => \Pixelated\OriginLock\Cloudflare\DashboardLinks::TRANSFORM_RULES,
				'severity'    => 'error',
				'title'       => __( 'Cloudflare® is not sending the key yet', 'pixelated-origin-lock' ),
				'explanation' => __( 'The plugin checked a request that came through Cloudflare®, and the {header} header was {state}. If blocking were turned on now, every visitor would be blocked.', 'pixelated-origin-lock' ),
				'fix'         => array(
					__( 'In Cloudflare®, open Rules, then Transform Rules, then "Modify Request Header", and check the header rule is deployed (turned on).', 'pixelated-origin-lock' ),
					__( 'Check the header name is exactly {header} and the value is the key shown in the plugin, with no spaces.', 'pixelated-origin-lock' ),
					__( 'Changes in Cloudflare® can take a minute to apply. Wait, then try again.', 'pixelated-origin-lock' ),
				),
			),
			'cannot_verify_path'           => array(
				'severity'    => 'warning',
				'title'       => __( 'The plugin could not check your setup through Cloudflare®', 'pixelated-origin-lock' ),
				'explanation' => __( 'Neither your browser\'s request nor the server\'s own test went through Cloudflare®, so the plugin cannot confirm visitors will get through once blocking is on.', 'pixelated-origin-lock' ),
				'fix'         => array(
					__( 'Visit this admin page using your normal domain name (not an IP address, a hosts-file entry or a temporary URL), then try again.', 'pixelated-origin-lock' ),
					__( 'Or start in monitor mode and check the log for a day before turning on blocking.', 'pixelated-origin-lock' ),
				),
			),
			'ip_method_unavailable'        => array(
				'severity'    => 'error',
				'title'       => __( 'The IP address method cannot be used on this server', 'pixelated-origin-lock' ),
				'explanation' => __( 'Your server replaces the Cloudflare® address with the visitor\'s, so it cannot tell whether a request came through Cloudflare® by IP address.', 'pixelated-origin-lock' ),
				'fix'         => array(
					__( 'Use the secret header (key) method.', 'pixelated-origin-lock' ),
				),
			),
			'self_lockout_access'          => array(
				'severity'    => 'error',
				'title'       => __( 'That change would lock you out of this plugin', 'pixelated-origin-lock' ),
				'explanation' => __( 'The access list you chose does not include you, so you would lose access to these settings as soon as you saved.', 'pixelated-origin-lock' ),
				'fix'         => array(
					__( 'Add yourself, or one of your roles, to the allowed list.', 'pixelated-origin-lock' ),
				),
			),
			'import_invalid'               => array(
				'severity'    => 'error',
				'title'       => __( 'That is not a valid Origin Lock export', 'pixelated-origin-lock' ),
				'explanation' => __( 'Nothing was imported. {detail} Origin Lock only accepts files exactly as it exports them: any other setting, such as whether protection is on, the key or the API token, makes the whole file invalid, so a file cannot be changed to turn protection on or replace security settings.', 'pixelated-origin-lock' ),
				'fix'         => array(
					__( 'On the other site, go to Origin Lock > Settings > Import/Export and download the export file again.', 'pixelated-origin-lock' ),
					__( 'Upload that file, or paste its whole contents, without changing it.', 'pixelated-origin-lock' ),
				),
			),
			'import_expired'               => array(
				'severity'    => 'warning',
				'title'       => __( 'The import is no longer waiting', 'pixelated-origin-lock' ),
				'explanation' => __( 'An imported file waits 30 minutes to be reviewed, and this one is gone. Nothing was changed.', 'pixelated-origin-lock' ),
				'fix'         => array(
					__( 'Upload or paste the export file again.', 'pixelated-origin-lock' ),
				),
			),
			'import_nothing_chosen'        => array(
				'severity'    => 'warning',
				'title'       => __( 'Nothing was chosen to import', 'pixelated-origin-lock' ),
				'explanation' => __( 'Each group of settings is only imported when its box is ticked. Nothing was changed.', 'pixelated-origin-lock' ),
				'fix'         => array(
					__( 'Tick the groups to import, or use "Select all", then import again.', 'pixelated-origin-lock' ),
				),
			),
			'mu_remove_failed'             => array(
				'severity'    => 'error',
				'title'       => __( 'The old must-use loader could not be removed', 'pixelated-origin-lock' ),
				'explanation' => __( 'Version 0.5.0 could add a loader file that kept Origin Lock running. It is no longer used, but WordPress could not delete {file}. While it is there, it starts Origin Lock on every request, even if the plugin is deactivated.', 'pixelated-origin-lock' ),
				'fix'         => array(
					__( 'Delete the file by hand (with your host\'s file manager or FTP), or ask your host to.', 'pixelated-origin-lock' ),
				),
			),
			'managed_by_others'            => array(
				'severity'    => 'error',
				'title'       => __( 'Only the people who manage Origin Lock can do this', 'pixelated-origin-lock' ),
				'explanation' => __( 'Origin Lock for Cloudflare® can only be deactivated, updated, replaced or edited by {managers}.', 'pixelated-origin-lock' ),
				'fix'         => array(
					__( 'Ask one of them to do it.', 'pixelated-origin-lock' ),
					__( 'To keep it up to date without them, they can turn on automatic updates in Origin Lock > Settings > Access.', 'pixelated-origin-lock' ),
				),
			),
			'auto_updates_unavailable'     => array(
				'severity'    => 'warning',
				'title'       => __( 'Automatic updates are turned off on this site', 'pixelated-origin-lock' ),
				'explanation' => __( 'WordPress is set not to update plugins automatically, so automatic updates cannot be turned on for Origin Lock. This is usually done by the host or by a setting in wp-config.php (such as AUTOMATIC_UPDATER_DISABLED).', 'pixelated-origin-lock' ),
				'fix'         => array(
					__( 'Ask your host, or whoever looks after wp-config.php, whether plugin automatic updates can be allowed.', 'pixelated-origin-lock' ),
					__( 'Otherwise, keep an eye on the Plugins screen and update Origin Lock yourself when a new version is available.', 'pixelated-origin-lock' ),
				),
			),
			'multisite_unsupported'        => array(
				'severity'    => 'error',
				'title'       => __( 'Network activation is not supported yet', 'pixelated-origin-lock' ),
				'explanation' => __( 'This version protects single WordPress sites. Multisite networks share one .htaccess file and need network-wide settings, which are planned for a future version.', 'pixelated-origin-lock' ),
				'fix'         => array(
					__( 'Activate the plugin on a single site instead of network-wide.', 'pixelated-origin-lock' ),
				),
			),
			'method_required'              => array(
				'severity'    => 'warning',
				'title'       => __( 'Tick at least one check', 'pixelated-origin-lock' ),
				'explanation' => __( 'Origin Lock needs at least one way to recognise traffic from Cloudflare®: the secret header, the Cloudflare® IP addresses, or both. Nothing was changed.', 'pixelated-origin-lock' ),
				'fix'         => array(
					__( 'Tick "Secret header (key)", "Cloudflare® IP addresses" or both (recommended), then save.', 'pixelated-origin-lock' ),
				),
			),
			'plugin_updated'               => array(
				'severity'    => 'info',
				'title'       => __( 'Origin Lock was updated to version {version}', 'pixelated-origin-lock' ),
				'explanation' => __( 'Here is what changed. Highlighted items are the ones most likely to affect you.', 'pixelated-origin-lock' ),
				'fix'         => array(
					__( 'Read the changes, then dismiss this message. The full changelog stays under Origin Lock > Help.', 'pixelated-origin-lock' ),
				),
			),
			'rotation_interval_invalid'    => array(
				'severity'    => 'warning',
				'title'       => __( 'Choose how often to change the key', 'pixelated-origin-lock' ),
				'explanation' => __( 'The key can be changed automatically as often as every hour or as rarely as every 90 days, using a whole number. Nothing was changed.', 'pixelated-origin-lock' ),
				'fix'         => array(
					__( 'Enter a whole number of 1 or more, choose hours, days or weeks, and keep the total between 1 hour and 90 days (for example, up to 2160 hours or 12 weeks).', 'pixelated-origin-lock' ),
					__( 'Every day is recommended for most sites.', 'pixelated-origin-lock' ),
				),
			),
			'wizard_choice_required'       => array(
				'severity'    => 'warning',
				'title'       => __( 'Please choose one of the options to continue', 'pixelated-origin-lock' ),
				'explanation' => __( 'This choice changes how the protection works, so the plugin does not pick one for you. Read the explanation under each option; the one marked "Recommended" suits this server.', 'pixelated-origin-lock' ),
				'fix'         => array(
					__( 'Select an option, then press Continue.', 'pixelated-origin-lock' ),
				),
			),
			'invalid_request'              => array(
				'severity'    => 'error',
				'title'       => __( 'That request could not be processed', 'pixelated-origin-lock' ),
				'explanation' => __( 'The form was missing information or had expired. This usually happens when a page has been open for a long time.', 'pixelated-origin-lock' ),
				'fix'         => array(
					__( 'Reload the page and try again.', 'pixelated-origin-lock' ),
				),
			),
			'unknown'                      => array(
				'severity'    => 'error',
				'title'       => __( 'Something unexpected went wrong', 'pixelated-origin-lock' ),
				'explanation' => __( 'The plugin hit an error it does not recognise: "{detail}". Full details were saved in the log (reference #{log_id}). Your site\'s protection settings were not changed.', 'pixelated-origin-lock' ),
				'fix'         => array(
					__( 'Try again. If the problem continues, send log entry #{log_id} to the plugin developer.', 'pixelated-origin-lock' ),
				),
			),
		);
	}
}
