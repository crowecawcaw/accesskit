# AccessKit Unix adapter

This is the Unix adapter for [AccessKit](https://accesskit.dev/). It exposes an AccessKit accessibility tree through the AT-SPI protocol.

## Compatibility with async runtimes

While this crate's API is purely blocking, it internally spawns asynchronous tasks on an executor.

- If you use tokio, make sure to enable the `tokio` feature of this crate.
- If you use another async runtime or if you don't use one at all, the default feature will suit your needs.


## AT-SPI Collection

The Unix adapter exposes `Collection.GetMatches` for structural navigation. Queries search the accessible subtree, including grafted AccessKit trees. Queries on the application root cover its adapter windows. Other AT-SPI services own and query their own trees.

Canonical order visits each accessible before its descendants. Reverse canonical order visits the same sequence in reverse, including when the caller sets a result limit. `traverse=false` restricts the search to direct accessible children. The other Collection methods are absent from D-Bus introspection.

Collection queries include objects after their D-Bus interfaces have been registered. During an update, pending objects are skipped before the result limit is applied. Each adapter tree is read consistently, and returned references can become defunct if the application removes them after the query.
