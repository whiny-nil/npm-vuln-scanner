# npm-vuln-scanner

A small Bash script to check a project's dependency tree against the packages compromised in the **September 2025 npm supply-chain attack** (the `chalk` / `debug` / `@ctrl/tinycolor` wave), and to scan `node_modules` for the known malware signatures.

It answers two questions fast:

1. **Are any watchlisted packages in my dependency tree?** — and if so, do the installed versions match the *compromised* versions?
2. **Is the known obfuscated payload actually present in my `node_modules`?**

## Requirements

- [`jq`](https://stedolan.github.io/jq/) — `brew install jq`
- [`ripgrep`](https://github.com/BurntSushi/ripgrep) (`rg`) — `brew install ripgrep`
- `npm` or `bun` (whichever manages the project)

## Usage

Run it from the root of a project (where `package.json` lives):

```sh
./npm-vuln-scanner.sh
```

Options via environment variables:

| Variable | Default | Purpose |
| -------- | ------- | ------- |
| `TOOL`   | `npm`   | Set to `bun` to read the dependency tree via `bun pm ls` instead of `npm ls`. |
| `DEBUG`  | `0`     | Set to `1` for verbose shell tracing. |

Example, for a Bun project:

```sh
TOOL=bun ./npm-vuln-scanner.sh
```

## What it does

1. Collects the full dependency tree (`npm ls --all --json` or `bun pm ls --json`).
2. Builds a name → `{versions, roots}` map so it can report **where** a package was pulled in from.
3. Compares every installed package against a built-in watchlist of compromised package/version pairs and prints a table: present or not, which versions are installed, and whether any match a known-bad version.
4. If `node_modules` exists, greps it for the attack's obfuscated malware signatures (e.g. `_0x112fa8`, `checkethereumw`) and loudly flags any hits.

## Notes

- The watchlist is embedded in the script; update it as new compromised packages are disclosed.
- A package showing up as "present" is not automatically compromised — check the "matches compromised?" column, which compares against the specific bad versions.

## Credits & acknowledgements

This script is **not original threat research.** It assembles and automates work published by the security community in response to the September 2025 npm supply-chain attack — the compromised-package watchlist and the indicators of compromise (the `_0x112fa8` / `checkethereumw` payload markers) come from those public advisories.

Sources:

- [Aikido — npm `debug` and `chalk` packages compromised](https://www.aikido.dev/blog/npm-debug-and-chalk-packages-compromised)
- [Hacker News discussion](https://news.ycombinator.com/item?id=45169794)
- [@P3b7_ on X](https://x.com/P3b7_/status/1965094840959410230)
- [Hacker News discussion (2)](https://news.ycombinator.com/item?id=45169657)

If you are the author of a script or list this was adapted from and would like direct attribution, please open an issue.

## License

MIT — see [LICENSE](./LICENSE).
