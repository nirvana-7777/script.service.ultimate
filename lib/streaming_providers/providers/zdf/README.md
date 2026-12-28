# ZDF provider

Live TV, events and VOD (Mediathek); optional account for favourites and
bookmarks. v2 provider (`_template_v2`). Capabilities and general limitations:
docstring of `provider.py`. VOD id grammar: `vod_ids.py`.

## VOD sources

| Folder / call | Source | Paging |
|---|---|---|
| root, Sender, Genres & mehr | static list, `getMetaCollectionContent` | upstream cursor |
| series, seasons | `seasonsByCanonical`, `seasonByCanonical` | upstream cursor |
| search | `getSearchResults` | upstream cursor |
| Kinder | page data of `https://www.zdf.de/kinder` | local offset |

## Kinder

`zdf.de/kinder` is a curated page, not a MetaCollection. Its data is embedded
in the HTML as Next.js flight chunks (as are the tokens).

* Join all chunks before parsing: JSON can be split across two of them.
* Anchor on the collection canonical, not on build ids, chunk numbers or the
  `_rsc` query parameter.
* Only titled `StaticHorizontalCluster` modules become folders. Promo, dynamic
  and grid modules, live items and links to other pages are left out.
* Lane items have two shapes: smart collections (movie, series) and single
  videos (episode, clip).
* The page is required: no collection or no lane raises `ServerError`, and
  nothing is cached. An empty lane is not listed.
* Cached for 10 minutes (`KIDS_PAGE_TTL`). Lane ids change if ZDF rebuilds a
  lane; an old id then raises `NotFoundError`.
* Tested against synthetic data only; not yet verified against the live page.

## Tests

From the repo root (some tests import from each other):

    PYTHONPATH=lib:lib/streaming_providers/providers/zdf/tests \
      python -m pytest -o consider_namespace_packages=true \
      lib/streaming_providers/providers/zdf/tests
