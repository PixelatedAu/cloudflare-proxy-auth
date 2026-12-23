<?php
/**
 * Context for the rules under "Top rules".
 *
 * @package Pixelated\OriginLock
 * @copyright 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031)
 * @license   GPL-3.0-or-later
 */

namespace Pixelated\OriginLock\Cloudflare;

/**
 * Explains a rule without a list of rules: the event's "source" says whose
 * rule it is; managed rules are named after the attack they stop, so a
 * short glossary of attack types covers them; CVE numbers link to
 * Cloudflare Radar, as Cloudflare's own WAF changelog does.
 */
final class RuleContext {

	private const DOCS = 'https://developers.cloudflare.com/';
	private const CVE  = 'https://radar.cloudflare.com/zero-wire/cves/';

	/**
	 * What to tell people about a rule.
	 *
	 * @param string $rule   Rule name ('' or the feature's name for features).
	 * @param string $source The event's source.
	 * @return array{text: string, cves: array<string, string>, tags: string[], docs: string, own: bool} cves: number => address; docs: Cloudflare documentation, or ''; own: a rule from the site's own Cloudflare account.
	 */
	public static function of( string $rule, string $source ): array {
		$source = strtolower( $source );
		$out    = array(
			'text' => '',
			'cves' => array(),
			'tags' => array(),
			'docs' => self::docs( $rule, $source ),
			'own'  => false,
		);
		if ( in_array( $source, array( 'firewallmanaged', 'waf' ), true ) ) {
			$tags        = RuleTags::of( $rule );
			$text        = self::attack( $rule );
			$out['text'] = '' !== $text ? $text : self::attack( str_replace( '-', ' ', implode( ', ', $tags ) ) );
			if ( '' === $out['text'] ) {
				$out['text'] = __( 'A rule Cloudflare® writes and keeps up to date against known attacks.', 'pixelated-origin-lock' );
			}
			$out['cves'] = self::cves( $rule . ' ' . implode( ' ', $tags ) );
			$out['tags'] = array_values( array_unique( array_map( array( self::class, 'tag_label' ), array_filter( $tags, static fn( $tag ) => ! str_starts_with( $tag, 'cve-' ) ) ) ) );
			return $out;
		}

		$own  = array(
			'firewallcustom' => __( 'Your own rule: someone with access to your Cloudflare® account wrote it. Its name is all Cloudflare® can say about it.', 'pixelated-origin-lock' ),
			'ratelimit'      => __( 'Your own rate limiting rule: a visitor sent more requests than it allows.', 'pixelated-origin-lock' ),
			'ip'             => __( 'Your own IP Access rule matched the visitor.', 'pixelated-origin-lock' ),
			'uablock'        => __( 'Your own rule against a browser or tool, by the name it gives itself.', 'pixelated-origin-lock' ),
			'zonelockdown'   => __( 'Your own rule: only the IP addresses you listed may open this address.', 'pixelated-origin-lock' ),
		);
		$same = array(
			'firewallrules' => 'firewallcustom',
			'iprange'       => 'ip',
			'asn'           => 'ip',
			'country'       => 'ip',
		);
		$key  = $same[ $source ] ?? $source;
		if ( isset( $own[ $key ] ) ) {
			$out['text'] = $own[ $key ];
			$out['own']  = true;
			return $out;
		}

		$features    = array(
			'bic'                         => __( 'The request was missing headers every normal browser sends, or had ones spammers use. Typical of scripts.', 'pixelated-origin-lock' ),
			'securitylevel'               => __( 'The visitor\'s IP address was recently seen attacking or spamming other sites.', 'pixelated-origin-lock' ),
			'botfight'                    => __( 'Cloudflare® recognised the visitor as an automated program, not a person.', 'pixelated-origin-lock' ),
			'botmanagement'               => __( 'Cloudflare® recognised the visitor as an automated program, not a person.', 'pixelated-origin-lock' ),
			'l7ddos'                      => __( 'Part of a flood of requests meant to overload the site.', 'pixelated-origin-lock' ),
			'hot'                         => __( 'Another website tried to show an image straight from this site.', 'pixelated-origin-lock' ),
			'validation'                  => __( 'The request was malformed, so Cloudflare® did not pass it on.', 'pixelated-origin-lock' ),
			'apishield'                   => __( 'The request did not fit the rules set for your API.', 'pixelated-origin-lock' ),
			'apishieldschemavalidation'   => __( 'The request did not match the format set for your API.', 'pixelated-origin-lock' ),
			'apishieldtokenvalidation'    => __( 'The request to your API had no valid token.', 'pixelated-origin-lock' ),
			'apishieldsequencemitigation' => __( 'Requests to your API came in an order that is not expected.', 'pixelated-origin-lock' ),
		);
		$out['text'] = $features[ $source ] ?? '';
		return $out;
	}

	/**
	 * What an attack type named in a rule means: at most the first two found.
	 *
	 * @param string $name Rule name, or tags.
	 */
	private static function attack( string $name ): string {
		$name  = str_replace( '_', ' ', $name );
		$found = array();
		foreach ( self::glossary() as $pattern => $text ) {
			if ( preg_match( $pattern, $name, $m, PREG_OFFSET_CAPTURE ) ) {
				$found[ $m[0][1] ] = $found[ $m[0][1] ] ?? $text;
				// One phrase, one meaning: "remote code execution" is not also "code".
				$name = substr_replace( $name, str_repeat( '#', strlen( $m[0][0] ) ), $m[0][1], strlen( $m[0][0] ) );
			}
		}
		// Broad categories say nothing more once the rule names something specific.
		$broad    = array_filter( array( self::glossary()['/broken access control/i'] ?? '', self::glossary()['/information disclosure|(data|information) leak/i'] ?? '' ) );
		$specific = array_diff( $found, $broad );
		$found    = $specific ? $specific : $found;
		ksort( $found );
		return implode( ' ', array_slice( array_unique( $found ), 0, 2 ) );
	}

	/**
	 * Attack types as Cloudflare names them, the more specific ones first.
	 *
	 * @return array<string, string> Pattern => meaning.
	 */
	private static function glossary(): array {
		return array(
			'/version control/i'                          => __( 'Looks for leftover Git or SVN folders, which can hold the site\'s source code and passwords.', 'pixelated-origin-lock' ),
			'/common files/i'                             => __( 'Looks for files left behind by accident, such as configuration files, logs and backups.', 'pixelated-origin-lock' ),
			'/file extension/i'                           => __( 'Asks for a type of file no site should hand out, such as a backup, a log or a database copy.', 'pixelated-origin-lock' ),
			'/vulnerability scanner|\bscanner\b/i'        => __( 'An automated tool that tries site after site for known weak spots.', 'pixelated-origin-lock' ),
			'/update script/i'                            => __( 'Tries to run the site\'s own update scripts without logging in.', 'pixelated-origin-lock' ),
			'/remote code execution|\brce\b/i'            => __( 'Tries to run the attacker\'s own program on the server, which would hand over the site.', 'pixelated-origin-lock' ),
			'/command injection|\bcmdi\b/i'               => __( 'Tries to slip operating system commands into a request so the server runs them.', 'pixelated-origin-lock' ),
			'/sql injection|\bsqli\b/i'                   => __( 'Tries to slip database commands into a form or address, to read or change the site\'s data.', 'pixelated-origin-lock' ),
			'/template injection|\bssti\b/i'              => __( 'Tries to slip code into the site\'s page templates so the server runs it.', 'pixelated-origin-lock' ),
			'/code injection/i'                           => __( 'Tries to slip program code into a request so the site runs it.', 'pixelated-origin-lock' ),
			'/cross[- ]site scripting|\bxss\b/i'          => __( 'Tries to plant a script in a page, to run in the browsers of people who open it.', 'pixelated-origin-lock' ),
			'/cross[- ]site request forgery|\bcsrf\b/i'   => __( 'Tries to make a logged-in person\'s browser do something they did not ask for.', 'pixelated-origin-lock' ),
			'/file inclusion|\b[lr]fi\b/i'                => __( 'Tries to make the site load a file it should not: a private one, or one from the attacker.', 'pixelated-origin-lock' ),
			'/(directory|path) traversal|\btraversal\b/i' => __( 'Uses addresses like "../../" to reach files outside the website\'s folder.', 'pixelated-origin-lock' ),
			'/file upload/i'                              => __( 'Tries to upload a harmful file, such as a program disguised as an image.', 'pixelated-origin-lock' ),
			'/web ?shell|backdoor/i'                      => __( 'Looks for, or tries to use, a hidden way in left by an earlier break-in.', 'pixelated-origin-lock' ),
			'/deseriali[sz]ation|object injection/i'      => __( 'Sends specially packed data that runs code when the site unpacks it.', 'pixelated-origin-lock' ),
			'/server[- ]side request forgery|\bssrf\b/i'  => __( 'Tries to make the server fetch addresses only it can reach, such as internal systems.', 'pixelated-origin-lock' ),
			'/\bxxe\b|xml external/i'                     => __( 'Sends XML that makes the server read private files or contact other systems.', 'pixelated-origin-lock' ),
			'/auth(entication|orization)? ?bypass/i'      => __( 'Tries to get past the login without a valid account.', 'pixelated-origin-lock' ),
			'/privilege escalation/i'                     => __( 'Tries to give an ordinary account administrator powers.', 'pixelated-origin-lock' ),
			'/broken access control/i'                    => __( 'Tries to use something meant only for logged-in people or administrators, without permission.', 'pixelated-origin-lock' ),
			'/information disclosure|(data|information) leak/i' => __( 'Tries to read information the site should keep private.', 'pixelated-origin-lock' ),
			'/open redirect/i'                            => __( 'Tries to use the site\'s address to send people to another website.', 'pixelated-origin-lock' ),
			'/denial of service|\bdos\b/i'                => __( 'Tries to make the site slow or unavailable.', 'pixelated-origin-lock' ),
			'/request smuggling/i'                        => __( 'Hides a second request inside the first, to get past security checks.', 'pixelated-origin-lock' ),
			'/brute[- ]force|credential/i'                => __( 'Tries passwords, often ones stolen from other sites.', 'pixelated-origin-lock' ),
			'/anomaly score/i'                            => __( 'The request looked suspicious in several small ways that together passed the limit.', 'pixelated-origin-lock' ),
		);
	}

	/**
	 * CVE numbers in a text, with their Cloudflare Radar pages; at most three.
	 *
	 * @param string $text Text.
	 * @return array<string, string> Number => address.
	 */
	private static function cves( string $text ): array {
		preg_match_all( '/\bCVE-\d{4}-\d{4,8}\b/i', $text, $m );
		$out = array();
		foreach ( array_slice( array_unique( array_map( 'strtoupper', $m[0] ) ), 0, 3 ) as $cve ) {
			$out[ $cve ] = self::CVE . $cve;
		}
		return $out;
	}

	/**
	 * A tag in words: "broken-access-control" becomes "Broken access control".
	 *
	 * @param string $tag Tag.
	 */
	public static function tag_label( string $tag ): string {
		$names = array(
			'wordpress'   => 'WordPress',
			'woocommerce' => 'WooCommerce',
			'php'         => 'PHP',
			'asp-net'     => 'ASP.NET',
			'nodejs'      => 'Node.js',
			'iis'         => 'IIS',
			'xss'         => 'XSS',
			'sqli'        => __( 'SQL injection', 'pixelated-origin-lock' ),
			'rce'         => __( 'Remote code execution', 'pixelated-origin-lock' ),
			'lfi'         => __( 'Local file inclusion', 'pixelated-origin-lock' ),
			'rfi'         => __( 'Remote file inclusion', 'pixelated-origin-lock' ),
			'dos'         => __( 'Denial of service', 'pixelated-origin-lock' ),
			'ssrf'        => 'SSRF',
			'csrf'        => 'CSRF',
			'xxe'         => 'XXE',
		);
		return $names[ $tag ] ?? ucfirst( trim( str_replace( array( '-', '_' ), ' ', $tag ) ) );
	}

	/**
	 * The page of Cloudflare's documentation about a feature, or ''.
	 *
	 * @param string $rule   Rule name.
	 * @param string $source Source, lower case.
	 */
	private static function docs( string $rule, string $source ): string {
		$pages = array(
			'firewallmanaged'             => 'waf/managed-rules/',
			'waf'                         => 'waf/managed-rules/',
			'firewallcustom'              => 'waf/custom-rules/',
			'firewallrules'               => 'waf/custom-rules/',
			'ratelimit'                   => 'waf/rate-limiting-rules/',
			'bic'                         => 'waf/tools/browser-integrity-check/',
			'securitylevel'               => 'waf/tools/security-level/',
			'botfight'                    => 'bots/get-started/bot-fight-mode/',
			'botmanagement'               => 'bots/get-started/bot-management/',
			'l7ddos'                      => 'ddos-protection/managed-rulesets/http/',
			'ip'                          => 'waf/tools/ip-access-rules/',
			'iprange'                     => 'waf/tools/ip-access-rules/',
			'asn'                         => 'waf/tools/ip-access-rules/',
			'country'                     => 'waf/tools/ip-access-rules/',
			'uablock'                     => 'waf/tools/user-agent-blocking/',
			'zonelockdown'                => 'waf/tools/zone-lockdown/',
			'hot'                         => 'waf/tools/scrape-shield/hotlink-protection/',
			'validation'                  => 'waf/tools/validation-checks/',
			'apishield'                   => 'api-shield/',
			'apishieldschemavalidation'   => 'api-shield/security/schema-validation/',
			'apishieldtokenvalidation'    => 'api-shield/security/jwt-validation/',
			'apishieldsequencemitigation' => 'api-shield/security/sequence-mitigation/',
		);
		// Only Super Bot Fight Mode sorts bots into groups ("definite bots").
		if ( str_starts_with( $source, 'bot' ) && preg_match( '/\b(definite|likely|verified) bots?\b/i', $rule ) ) {
			return self::DOCS . 'bots/get-started/super-bot-fight-mode/';
		}
		return isset( $pages[ $source ] ) ? self::DOCS . $pages[ $source ] : '';
	}
}
