# IT Assistant block lists

Website block lists for IT Assistant, rebuilt every night from public lists.

Each night a GitHub Actions job downloads the public lists named in `main.go`, sorts them into categories (malware, adult, gambling, social media and so on), and publishes the result to the `lists` branch of this repository. Managed PCs download the lists from there.

## What is published

The `lists` branch holds:

- one `.pack` file per category. A pack is a compact list of shortened fingerprints of domain names, not the names themselves;
- `manifest.json`, which lists every pack with its size and checksum;
- `manifest.sig`, a signature over the manifest. PCs refuse lists that are not signed with the matching key;
- `SOURCES.md`, the public lists used in that build, with their licences and counts.

A short list of essential names (Microsoft, Google, the major Australian banks and government services, and others) is always kept out of every pack, whatever the public lists say.

## Sources and licences

The lists come from [HaGeZi DNS blocklists](https://github.com/hagezi/dns-blocklists) (GPL-3.0), [The Block List Project](https://github.com/blocklistproject/Lists) (MIT) and the [UT1 blacklists](https://dsi.ut-capitole.fr/blacklists/) of the University of Toulouse (CC BY-SA 4.0). Each keeps its own licence.

## Running it

The job runs by itself at about 3:30 am Sydney time. To run it by hand: Actions, "block lists", "Run workflow".

It needs one repository secret, `FEED_SIGNING_KEY`. Without it the job stops and publishes nothing. If every source for a category fails to download, the job also stops, so a bad night never switches protection off.
