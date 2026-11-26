# Prof Snehal Jog's Lectures

The `prof-snehal-jog` folder is a visible, paid-access collection for UGC NET
(`qjPZtz`). It follows the existing recordings' canonical placements rather than
moving lectures out of their original series. Selecting a series limits the
available papers; papers retain their existing units and entitlement checks.
No free-access flag, subscription change, or playback bypass is introduced.

Membership is curated in the folder's `collection_lecture_ids` field. Preview or
refresh it when new Snehal Jog recordings are added:

```sh
venv/bin/python provision_snehal_collection.py --report ../outputs/snehal-collection/preview.json
venv/bin/python provision_snehal_collection.py --apply --report ../outputs/snehal-collection/published.json
```

The script writes only `EXAM#qjPZtz / folders#prof-snehal-jog` in `LectureCatalog`.
It records the previous metadata and verifies the resulting collection. Existing
lecture, module, placement, user, payment, and subscription records are untouched.
Moves and deletions are reflected through the canonical placement pointers;
recordings reassigned to another instructor are excluded on reads.

Deploy the updated `lecture_catalog.py` backend before deploying the frontend
changes to `lectureCatalog.ts` and `CatalogBrowser.tsx`. Keep
`NEXT_PUBLIC_LECTURE_CATALOG_ENABLED=true`. The existing paid lecture player is
used without changes. The folder URL is:

```text
/past-lectures?ex=qjPZtz&folder=prof-snehal-jog
```

Validation: `venv/bin/python -m unittest test_lecture_catalog -v`, frontend
TypeScript check/build, and `tests/snehal-collection-browser.mjs` against a local
frontend with `/api/` as its base URL. The browser test mocks all API requests
and checks paid playback, free-user locks, series/paper filters, refresh, search,
return navigation, and mobile layout.
