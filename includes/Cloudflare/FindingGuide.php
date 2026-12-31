<?php
/**
 * Step-by-step help for the security checks.
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock\Cloudflare;

/**
 * Why a check matters, when to leave it, how to fix it by hand, what could
 * go wrong and how to undo it. Few on purpose: menus in Cloudflare change
 * and nothing tells us. Read them against Cloudflare's documentation before
 * a release and move CHECKED. Checks without a guide keep their text and link.
 */
final class FindingGuide {

	/**
	 * When the steps were last compared with Cloudflare's documentation.
	 */
	public const CHECKED = '2026-12-31';

	/**
	 * Finding class pattern => guide, for checks named cf-{class}.
	 */
	private const FINDINGS = array(
		'/always_use_https/'               => 'always-https',
		'/hsts/'                           => 'hsts',
		'/min_tls|tls_version|tls_1_[01]/' => 'min-tls',
		'/security_txt/'                   => 'security-txt',
		'/bot_fight/'                      => 'bot-fight',
		'/dangling/'                       => 'dangling',
		'/unproxied/'                      => 'unproxied',
		'/^dmarc_record_missing$/'         => 'dmarc',
		'/^spf_record_missing$/'           => 'spf',
		'/managed_rule/'                   => 'managed-rules',
		'/mfa|two_factor|2fa/'             => 'mfa',
	);

	/**
	 * Which guide a check has, or ''.
	 *
	 * @param string $check_id Check id.
	 */
	public static function key( string $check_id ): string {
		if ( ! str_starts_with( $check_id, 'cf-' ) ) {
			return in_array( $check_id, array( 'always-https', 'hsts', 'min-tls', 'security-txt' ), true ) ? $check_id : '';
		}
		foreach ( self::FINDINGS as $pattern => $key ) {
			if ( preg_match( $pattern, substr( $check_id, 3 ) ) ) {
				return $key;
			}
		}
		return '';
	}

	/**
	 * A guide. leave: when to do nothing; careful: what could go wrong;
	 * values: label => text to copy. Any of them can be empty.
	 *
	 * @param string $key Guide.
	 * @return array{leave: string, careful: string, steps: string[], undo: string, values: array<string, string>}|null
	 */
	public static function get( string $key ): ?array {
		$edge     = __( 'In Cloudflare®, open SSL/TLS > Edge Certificates for this domain.', 'pixelated-origin-lock' );
		$settings = __( 'In Cloudflare®, open Security > Settings for this domain.', 'pixelated-origin-lock' );
		$dns      = __( 'In Cloudflare®, open DNS > Records for this domain.', 'pixelated-origin-lock' );
		$guide    = array(
			'leave'   => '',
			'careful' => '',
			'steps'   => array(),
			'undo'    => '',
			'values'  => array(),
		);
		switch ( $key ) {
			case 'security-txt':
				$guide['leave']   = __( 'It is good manners rather than protection. Leave it if nobody would read the messages.', 'pixelated-origin-lock' );
				$guide['careful'] = __( 'Everything in the file is public. Use an address made for this, such as security@ your domain, and make sure it exists and somebody reads it.', 'pixelated-origin-lock' );
				$guide['steps']   = array(
					$settings,
					__( 'Filter by "Web application exploits" and find security.txt.', 'pixelated-origin-lock' ),
					__( 'Select the edit icon, fill in Contact and Expires, and save. Expires should be less than a year away.', 'pixelated-origin-lock' ),
					__( 'Turn security.txt on.', 'pixelated-origin-lock' ),
				);
				$guide['undo']    = __( 'Turn security.txt off in the same place. Cloudflare® keeps what you filled in.', 'pixelated-origin-lock' );
				break;
			case 'always-https':
				$guide['careful'] = __( 'It applies to every hostname on the domain that goes through Cloudflare®. A subdomain that only works on http:// stops working.', 'pixelated-origin-lock' );
				$guide['steps']   = array(
					__( 'Open your site and its subdomains with https:// and check that they work.', 'pixelated-origin-lock' ),
					$edge,
					__( 'Turn on Always Use HTTPS.', 'pixelated-origin-lock' ),
				);
				$guide['undo']    = __( 'Turn it off in the same place.', 'pixelated-origin-lock' );
				break;
			case 'min-tls':
				$guide['careful'] = __( 'It applies to every hostname on the domain that goes through Cloudflare®. Browsers from before about 2014 and very old payment or stock systems that connect to your site stop working.', 'pixelated-origin-lock' );
				$guide['steps']   = array(
					$edge,
					__( 'Set Minimum TLS Version to TLS 1.2.', 'pixelated-origin-lock' ),
				);
				$guide['undo']    = __( 'Choose the earlier version in the same place.', 'pixelated-origin-lock' );
				break;
			case 'hsts':
				$guide['leave']   = __( 'Always Use HTTPS gives you most of the benefit. Leave HSTS off if you are not sure that every subdomain will keep working over HTTPS.', 'pixelated-origin-lock' );
				$guide['careful'] = __( 'This one is hard to undo: browsers remember it for as long as you set, and visitors cannot open the site if HTTPS stops working in that time.', 'pixelated-origin-lock' );
				$guide['steps']   = array(
					$edge,
					__( 'Under HTTP Strict Transport Security (HSTS), select Enable HSTS and read the warning.', 'pixelated-origin-lock' ),
					__( 'Start with a short Max Age Header, such as one month. Leave "Apply HSTS policy to subdomains" and Preload off until you are sure.', 'pixelated-origin-lock' ),
				);
				$guide['undo']    = __( 'Set Max Age Header to 0 and keep HTTPS working. Each browser forgets it the next time it visits.', 'pixelated-origin-lock' );
				break;
			case 'bot-fight':
				$guide['leave']   = __( 'Leaving it off is often right. Turn it on only if bots cause you trouble and nothing below applies to you.', 'pixelated-origin-lock' );
				$guide['careful'] = __( 'It can block Jetpack, uptime monitors, payment webhooks and apps that use your site, and custom rules cannot make exceptions to it.', 'pixelated-origin-lock' );
				$guide['steps']   = array(
					$settings,
					__( 'Filter by "Bot traffic" and turn on Bot Fight Mode.', 'pixelated-origin-lock' ),
					__( 'Over the next days, look at Origin Lock > Activity for services you know that were challenged or blocked.', 'pixelated-origin-lock' ),
				);
				$guide['undo']    = __( 'Turn it off in the same place.', 'pixelated-origin-lock' );
				break;
			case 'unproxied':
				$guide['leave']   = __( 'Records for email, FTP or other services that are not websites have to stay on "DNS only".', 'pixelated-origin-lock' );
				$guide['careful'] = __( 'Turning on the proxy for a mail server\'s record stops your email.', 'pixelated-origin-lock' );
				$guide['steps']   = array(
					$dns,
					__( 'Find the record. If you no longer use it, delete it.', 'pixelated-origin-lock' ),
					__( 'If it is a website, edit it, turn on the proxy (orange cloud) and save. Then check that the website works.', 'pixelated-origin-lock' ),
				);
				$guide['undo']    = __( 'Edit the record and turn the proxy off again.', 'pixelated-origin-lock' );
				break;
			case 'dangling':
				$guide['careful'] = __( 'Write the record down before you delete it, and ask whoever set it up if you are not sure.', 'pixelated-origin-lock' );
				$guide['steps']   = array(
					$dns,
					__( 'Find the record and open its hostname in a browser. An error from a service you no longer use confirms it.', 'pixelated-origin-lock' ),
					__( 'Edit the record and delete it.', 'pixelated-origin-lock' ),
				);
				$guide['undo']    = __( 'Add the record again as you wrote it down.', 'pixelated-origin-lock' );
				break;
			case 'dmarc':
				$guide['careful'] = __( 'Add this only if there is no DMARC record yet: two records cancel each other out. The value below only watches and does not stop any email. Make it stricter later, once you know that all your own email passes.', 'pixelated-origin-lock' );
				$guide['steps']   = array(
					$dns,
					__( 'Search for _dmarc and check that there is no record with that name.', 'pixelated-origin-lock' ),
					__( 'Add a record of type TXT with the name and content below, and save.', 'pixelated-origin-lock' ),
				);
				$guide['undo']    = __( 'Delete the record.', 'pixelated-origin-lock' );
				$guide['values']  = array(
					__( 'Name', 'pixelated-origin-lock' ) => '_dmarc',
					__( 'Content', 'pixelated-origin-lock' ) => 'v=DMARC1; p=none',
				);
				break;
			case 'spf':
				$guide['careful'] = __( 'A record that leaves out a service you send email through sends that email to spam. We cannot know all of them, so there is no value to copy here.', 'pixelated-origin-lock' );
				$guide['steps']   = array(
					__( 'List every service that sends email for your domain: your mailboxes, the newsletter, the web shop, WordPress itself.', 'pixelated-origin-lock' ),
					__( 'Find the SPF text each service asks for in its help pages, usually starting with "include:".', 'pixelated-origin-lock' ),
					$dns,
					__( 'Add one record of type TXT with the name @ that holds all of them: "v=spf1", then each text, then "~all". Never add a second SPF record.', 'pixelated-origin-lock' ),
				);
				$guide['undo']    = __( 'Delete the record.', 'pixelated-origin-lock' );
				break;
			case 'managed-rules':
				$guide['leave']   = __( 'Leave it if you are on the Free plan. A smaller set of these rules is already on there.', 'pixelated-origin-lock' );
				$guide['careful'] = __( 'The rules can block editors who save unusual content. Look at Origin Lock > Activity afterwards.', 'pixelated-origin-lock' );
				$guide['steps']   = array(
					$settings,
					__( 'Filter by "Web application exploits" and turn on the Cloudflare® managed ruleset.', 'pixelated-origin-lock' ),
				);
				$guide['undo']    = __( 'Turn it off in the same place.', 'pixelated-origin-lock' );
				break;
			case 'mfa':
				$guide['careful'] = __( 'Keep the backup codes somewhere safe, not only on the phone.', 'pixelated-origin-lock' );
				$guide['steps']   = array(
					__( 'Only the person themselves can do this. Ask them to log in to Cloudflare®.', 'pixelated-origin-lock' ),
					__( 'They open My Profile > Authentication and add an authenticator app or a security key.', 'pixelated-origin-lock' ),
				);
				break;
			default:
				return null;
		}
		return $guide;
	}
}
