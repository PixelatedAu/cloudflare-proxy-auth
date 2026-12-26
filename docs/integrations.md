# Adding an integration

An integration tells Origin Lock how another plugin works, so Settings > Other plugins can check that the two get along behind Cloudflare. It can live in the other plugin or in a small plugin of its own.

**Integrations describe; Origin Lock decides.** An integration cannot approve an exception, change Cloudflare or see keys and tokens.

## Example

```php
add_filter( 'pxol_integrations', function ( $integrations ) {
	// Defined inside the filter, so nothing loads when Origin Lock is not active.
	$integrations[] = new class() extends \Pixelated\OriginLock\Integrations\Integration {
		public function contract(): int {
			return 1; // The contract version this was written for.
		}
		public function id(): string {
			return 'example-security';
		}
		public function name(): string {
			return 'Example Security';
		}
		public function active(): bool {
			return defined( 'EXAMPLE_VERSION' );
		}
		public function visitor_address(): ?string {
			return example_get_visitor_ip();
		}
		public function address_fix(): ?\Pixelated\OriginLock\Integrations\Fix {
			return new \Pixelated\OriginLock\Integrations\Fix(
				__( 'Choose "CF-Connecting-IP" as the address source.', 'example' ),
				'admin.php?page=example',
				__( 'Open Example settings', 'example' )
			);
		}
	};
	return $integrations;
} );
```

## Questions

Extend `Integration`. `contract()`, `id()`, `name()` and `active()` are required. The rest have a default of "nothing to say".

| Method | Answers |
|---|---|
| `kind()` | `SECURITY` (default) or `TOOL`, for a plugin that connects an outside service |
| `version()` | The plugin's version |
| `connected()` | For a tool: whether it is connected; `null` if unknown |
| `login_url()` | The login page's address if the plugin moved it. Other sites' addresses are ignored |
| `visitor_address()` | The address the plugin records for the current visitor. Compared in memory; never stored or shown |
| `address_fix()` | What to change when that address is wrong. Origin Lock adds what has to be safe first |
| `needs()` | `Need` objects: what must stay reachable. The ways in are a fixed list |
| `findings( Site $site )` | `Finding` objects: anything else worth knowing, each with an optional `Fix` |

## Rules

- Change nothing, make no remote requests, and be quick. Check that the functions you call do the same: some "get" functions write.
- An integration that throws an error is skipped and logged under "Detection".
- `id()` must be unique: lowercase letters, digits and hyphens. A built-in integration cannot be replaced.
- `Fix` takes a page under `/wp-admin/` (`admin.php?page=example`), never a full address. Set its last argument to `true` for a page in the network admin.
- Give your own helper methods a prefix or make them `private`: later versions may add questions to `Integration`.
- Text is shown as plain text; HTML is escaped.

## Versions of the contract

`Registry::CONTRACT` is the current version (1). An integration written for a newer version than the installed Origin Lock knows is skipped and logged. When the contract grows, `Integration` gets a default for the new question, so integrations that extend it keep working.
