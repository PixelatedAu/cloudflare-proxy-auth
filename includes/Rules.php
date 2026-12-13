<?php
/**
 * Generates web server rules.
 *
 * @package Pixelated\OriginLock
 */

namespace Pixelated\OriginLock;

/**
 * Builds the .htaccess block (and an Nginx equivalent for reference).
 */
final class Rules {

	public const MARKER = 'force all traffic through Cloudflare';

	/**
	 * .htaccess block for the secret header method.
	 *
	 * @param string   $header     Header name.
	 * @param string[] $keys       Accepted keys (current, plus pending/previous during a change).
	 * @param string[] $server_ips The server's own addresses.
	 */
	public static function htaccess_key( string $header, array $keys, array $server_ips ): string {
		$lines = array(
			'# BEGIN ' . self::MARKER,
			'# Using Header Key',
			'# Managed by Pixelated Origin Lock. Change these rules in WordPress, not here.',
			'<IfModule mod_rewrite.c>',
			"\tRewriteEngine On",
			'',
			"\t# Allow the server itself (loopback, wp-cron, etc.)",
			"\tRewriteCond %{REMOTE_ADDR} !^(" . self::ip_alternation( $server_ips ) . ')$',
			'',
			"\t# Everyone else must carry the Cloudflare-injected header",
			"\tRewriteCond %{HTTP:" . $header . '} !^(' . implode( '|', array_map( array( self::class, 'quote' ), $keys ) ) . ')$',
			"\tRewriteRule ^ - [F,L]",
			'</IfModule>',
			'# END ' . self::MARKER,
		);
		return implode( "\n", $lines );
	}

	/**
	 * .htaccess block for the Cloudflare IP method.
	 *
	 * Wrapped in IfModule so servers without Apache 2.4 access control get no
	 * error page; the WordPress-level check still runs as a backup.
	 *
	 * @param string[] $v4         Cloudflare IPv4 ranges.
	 * @param string[] $v6         Cloudflare IPv6 ranges.
	 * @param string[] $server_ips The server's own addresses.
	 */
	public static function htaccess_ip( array $v4, array $v6, array $server_ips ): string {
		$lines   = array(
			'# BEGIN ' . self::MARKER,
			'# Using IP CF Addresses',
			'# Managed by Pixelated Origin Lock. Change these rules in WordPress, not here.',
			'<IfModule mod_authz_core.c>',
			"\t<RequireAny>",
			"\t\t# Hosting server and localhost",
			"\t\tRequire ip " . implode( ' ', array_merge( array( '127.0.0.1', '::1' ), $server_ips ) ),
			'',
			"\t\t# Cloudflare IPv4",
		);
		$lines   = array_merge( $lines, self::require_lines( $v4 ) );
		$lines[] = '';
		$lines[] = "\t\t# Cloudflare IPv6";
		$lines   = array_merge( $lines, self::require_lines( $v6 ) );
		$lines[] = "\t</RequireAny>";
		$lines[] = '</IfModule>';
		$lines[] = '# END ' . self::MARKER;
		return implode( "\n", $lines );
	}

	/**
	 * Nginx equivalent, for sites that cannot use .htaccess.
	 *
	 * @param string   $method     key|ip.
	 * @param string   $header     Header name.
	 * @param string   $key        Current key.
	 * @param string[] $ranges     Cloudflare ranges.
	 * @param string[] $server_ips Server addresses.
	 */
	public static function nginx( string $method, string $header, string $key, array $ranges, array $server_ips ): string {
		$ips = array_merge( array( '127.0.0.1', '::1' ), $server_ips );
		if ( Settings::METHOD_IP === $method ) {
			$lines = array( '# Pixelated Origin Lock: only allow Cloudflare (place inside the server { } block)' );
			foreach ( array_merge( $ips, $ranges ) as $range ) {
				$lines[] = 'allow ' . $range . ';';
			}
			$lines[] = 'deny all;';
			return implode( "\n", $lines );
		}
		$var = '$http_' . strtolower( str_replace( '-', '_', $header ) );
		return implode(
			"\n",
			array(
				'# Pixelated Origin Lock: require the Cloudflare header (place inside the server { } block)',
				'set $pxol_allow 0;',
				'if (' . $var . ' = "' . $key . '") { set $pxol_allow 1; }',
				'if ($remote_addr ~ "^(' . self::ip_alternation( $server_ips ) . ')$") { set $pxol_allow 1; }',
				'if ($pxol_allow = 0) { return 403; }',
			)
		);
	}

	/**
	 * Regex alternation of loopback plus server addresses.
	 *
	 * @param string[] $server_ips Addresses.
	 */
	private static function ip_alternation( array $server_ips ): string {
		$ips = array_values( array_unique( array_merge( array( '127.0.0.1', '::1' ), $server_ips ) ) );
		return implode( '|', array_map( array( self::class, 'quote' ), $ips ) );
	}

	/**
	 * Escape a literal for an Apache/PCRE pattern.
	 *
	 * @param string $value Literal.
	 */
	private static function quote( string $value ): string {
		return preg_quote( $value, '/' );
	}

	/**
	 * "Require ip" lines, four ranges per line.
	 *
	 * @param string[] $ranges Ranges.
	 * @return string[]
	 */
	private static function require_lines( array $ranges ): array {
		$lines = array();
		foreach ( array_chunk( $ranges, 4 ) as $chunk ) {
			$lines[] = "\t\tRequire ip " . implode( ' ', $chunk );
		}
		return $lines;
	}
}
