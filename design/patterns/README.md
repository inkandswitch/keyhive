# Patterns

How to build common sharing setups out of Keyhive's parts. Each page is written for app developers: what to call, who ends up holding what, and what the setup can and cannot do.

The diagrams use the certflow and rain notations from [Keyhive Lab Note #8][lab note 8]. Arrows run the way authority flows, from the subject toward whoever receives it. A certflow diagram is a snapshot; a rain diagram adds time, so it can show what a revocation takes away.

Each page's diagrams live in a directory named after it, as a `.certflow` or `.rain` source with the SVG rendered from it. Edit the source, then check and render it with [`rain-diagram`][rain]:

```console
$ rain-diagram check --deny-warnings published-keys/publishing.certflow
$ rain-diagram render published-keys/publishing.certflow -o published-keys/publishing.svg
```

A diagram that shows a refusal on purpose warns about it; its source says so at the top.

| Pattern                              | Use it when                                                                    |
|--------------------------------------|--------------------------------------------------------------------------------|
| [Published Keys](./published-keys.md) | Whoever has a link should read a set of documents, without a CGKA leaf each |

For conventions at the level of the authority graph (roles, pinning, rotation, rooting level), see [Keyline Patterns](../keyline/patterns.md).

[lab note 8]: https://www.inkandswitch.com/keyhive/notebook/08/
[rain]: https://github.com/inkandswitch/rain
