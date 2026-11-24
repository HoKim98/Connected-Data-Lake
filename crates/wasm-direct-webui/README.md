# wasm-direct-webui

The console guest of Connected Data Lake, served by the wasm-direct gateway on
wasm-direct-core eDMA.

This crate is a pull request to the user and to the industries that
wasm-direct-core serves. It holds the guest that `console.mobilex.kr` and
`get.mobilex.kr` run under the wasm-direct gateway, written in the form and
the style of wasm-direct-core. The console stays a stateless front end: it
gathers resources and relays to the controllers, and every function behind
it belongs to the local controller.

## What it does

The guest exports one route for every request of its deployment, `^/`, under
the `offload` attribute of wasm-direct-http. Each request reads the settings
file that the deployment mounts from its ConfigMap
(`/etc/wasm-direct-console/config.json`, the `Config` of wasm-direct-console)
through one eDMA read, and answers `/config.json` with that `Config` as JSON
for its page, `/downloads/` with the `Catalog` of its release store,
`/downloads/<name>` with the `Downloads` of the same store,
`/downloads/blobs/<blob>` with its `Blobs`, and every other path with the
`Site` of its `assets`.

| Mod         | Struct      | Role                                                                                              |
| ----------- | ----------- | ------------------------------------------------------------------------------------------------- |
| `blobs`     | `Blobs`     | The blobs of a release store: each answers its contents under the name of its download             |
| `catalog`   | `Catalog`   | The catalog of a release store: `/downloads/` answers the JSON array of its download names         |
| `downloads` | `Downloads` | The downloads of a release store: a package answers `307` to its blob, a JSON document `200`       |
| `site`      | `Site`      | The site of a deployment: `/` answers the page or the installation script, every other path its file |
| `winget`    | `Winget`    | The WinGet REST source of a release store: information, search and manifest from its manifest row  |

`Downloads::new(assets.releases)` serves the release store, the file store of
wasm-direct-fs that the release image volume carries. `/downloads/<name>`, a
single name after `/downloads/`, answers `307` with the `location`
`/downloads/blobs/<sha256sum>.blob`: the object key of the row of the store
file `downloads/<name>`, the SHA-256 of its contents in lowercase
hexadecimal, read through `Stat::of` of wasm-direct-fs in one eDMA read of
the row file, with zero bytes of the contents. The user keeps the name after
`downloads/`, and the bytes come from the blob of the same contents. A name
absent from the store answers `404`. A JSON document of the releases
(`manifest.json` and `controller-<platform>.json`, which the update owners
of the installed controllers read) answers `200` with the contents carried
in its row, and larger contents go from the object file of the key through
one eDMA splice of `copy_from_file`, the form of `Blobs`.

`Blobs::new(assets.releases)` serves the blobs of the same store.
`/downloads/blobs/<sha256sum>.blob` answers `200` with
`content-disposition: attachment; filename="<name>"`, the first download in
byte order whose row holds the object key `<sha256sum>`, found through the
`Listing` of `downloads` and one eDMA read of each row file. Contents of up
to 4,096 bytes, carried in the row, go as the body; larger contents go from
the object file of the key to the connection through `copy_from_file` of
wasm-direct-http, one eDMA splice with zero copies through the guest. A path
outside the blob form and a key that no download holds answer `404`.

`Winget::new(assets.releases, assets.winget)` serves the WinGet REST source
that `winget source add --name DataPond --arg https://get.mobilex.kr/winget`
reaches. Each request reads the WinGet manifest row of the store, such as
`downloads/winget.json`, through `Filesystem::read` of wasm-direct-fs in one
eDMA read, and takes its `Information`, `Manifest`, `Search` and `Fields`
with the JSON codec of wasm-direct-core, the three data sections borrowed
from the row bytes as they stand. `/winget/information` answers
`{"Data": <Information>}`. `/winget/manifestSearch` answers
`{"Data": [<Search>]}` when the `Query` meets a value of any field, one of
the `Inclusions` meets its field and every one of the `Filters` meets its
field; `Exact` matches byte for byte, `CaseInsensitive` in any case, and
every other match type inside the value in any case. A search the package
misses answers `204`. `/winget/packageManifests/<identifier>` answers
`{"Data": <Manifest>}` for an identifier of the `PackageIdentifier` field
and `204` for another. Another path, and a deployment without the row,
answer `404`.

`Site::new(assets)` serves the asset volume `assets.root`. `/` answers
`assets.document`, the page of the console; the release deployment names zero
page, and its `/` answers `assets.installation`, the installation script that
`curl -fsSL https://get.mobilex.kr | sh` runs. Every other path answers the
file it names in the asset volume through `Directory::send` of
wasm-direct-static: its media type, its length, and its bytes spliced from
the image volume into the connection. The code names zero asset file: the
image volume holds the files, and the ConfigMap names the root and the page.

`Catalog::new(assets.releases)` answers `/downloads/` with the names of the
files of the `downloads` table of the release store, read through the
`Listing` of wasm-direct-fs, as one JSON array in byte order under
`access-control-allow-origin: *`, so the console page of another origin
reads it; a store without the table answers `404`.

The asset tree `assets` holds the page of the console: `index.html`,
`style.css` and the module `console.js`. The page reads `/config.json` and
then `GET <controllerUrl>/v1/workspace` of the local controller. When the
local controller answers, the page shows the dashboard: one card per
controller of the account, sorted by name and laid out from the left over
the whole width, each with the symbol of its platform, its name, its
platform and architecture, its cores and memory, and each volume with a
meter of its used bytes and its free and total bytes; a stopped controller
shows faded. While the page shows, it holds one request
`GET /v1/workspace?after=<generation>`, which the controller answers only
when the generation of its workspace moves (a sign-in, a change of the drives
of its machine, or `POST /v1/workspace`, the notice another controller of the
account hands it at its own sign-in or change of drives), so every change reaches the
screen without a refresh of the user and the page holds zero timers at rest;
a hidden page holds none and asks at once when it shows again, and a request
that fails asks again once after 1 s. The card
of the machine of the local controller, the one whose identity equals the
`id` of `GET <controllerUrl>/v1/info`, gives each volume `Open`, which lists
it in the files section below the cards through `GET /v1/files?path=`, each
directory opening its own listing and each file saved from `GET
/v1/files/content?path=`, and `Mount`, which mounts it through `POST
/v1/mounts?resource=<id>` of the `id` of its telemetry disk and shows
`Mounted`, `Unsupported` for the 501 of a platform without its drive (macOS),
or the status of the answer, and each empty disk, a telemetry disk at an
empty mount point, shows its name with `Mount` alone, which mounts it as the
block device of an NVMe controller of the host; it lists the drives of `GET
/v1/mounts` with their target and state and the count of `GET
/v1/vpn/pairs`, each from an answer of 200 alone, so a controller without its
`mount` or `vpn` switch shows its card without them. Every other card the
local controller reaches gives each
volume `Open` too, which lists that machine in the same files section through
`GET <controllerUrl>/v1/peers/<key>/v1/files?path=` and saves each file from
`GET <controllerUrl>/v1/peers/<key>/v1/files/content?path=`, and lists the
drives and the count of VPN pairs of that machine through `GET
<controllerUrl>/v1/peers/<key>/v1/mounts` and `GET
<controllerUrl>/v1/peers/<key>/v1/vpn/pairs`, the local
controller asking the controller of the key in the network of the account.
Beside
the cards, the tab `User settings` (`#settings`) shows the account the
controller stands registered to (`GET <controllerUrl>/v1/account`) and the
third-party account management systems of the operator (`GET
/v1/account/providers`), each with its issuer, its client and a `Share`
button that asks `POST /v1/account/providers/share` for its anonymous link
and shows it, and a form that registers one more OpenID Connect provider
through `POST /v1/account/providers`. An address with `?invite=<key>` reads
the link at `<anonymousLinkOrigin>/v1/links/<key>` and the OpenID Connect
discovery of its provider and moves the browser to the sign-in window of
that provider through the authorization code flow with PKCE (`S256`) and
`<consoleOrigin>/auth/callback` as its redirection, which the guest answers
with `303` to the page under the same query,
whatever the local controller; back at the console with its `code`, the
page exchanges it at the token endpoint of the provider and registers the
claims of the ID token with the local controller through `POST
/v1/account`. When the local controller answers nothing at that return,
the page asks the relay on its own origin for the keys of the account
(`GET /remote` under `Authorization: Bearer <iss>#<sub>`, the token the
relay owner of each controller registers under) and shows the dashboard
and the tab `User settings` of the first key whose `GET
/remote/<key>/v1/workspace` answers, under the same token; the relay
answers no cross-origin request, and the routes of the console host carry
`/remote` to it. When the local controller answers nothing otherwise, or no
key answers, the page takes the release origin from
`releaseManifest`, finds the platform of the
browser (Linux where the browser names none), and shows the introduction of
Data Pond with the installation of the controller: the symbol of the
platform, its one-line command in the Monokai colors with Fira Code
(`curl -fsSL <origin> | sh` on Linux and macOS, the two WinGet commands of
the `DataPond` source on Windows), and on Linux one download button per
distribution package of the catalog, each with the symbol of its
distribution. The tree carries the Data Pond image with its transparent
background, the platform and distribution symbols from devicon and
simple-icons, and Fira Code with its SIL Open Font License.

## Why it stands as a crate

One PolyASM guest goes into one bytecode image, and one image into one
Deployment: the console Deployment and the release Deployment run this guest
with their own ConfigMap and their own asset image.

## The wasm-direct-core parts it carries out

| wasm-direct-core part                                                    | Where                                        |
| ------------------------------------------------------------------------ | -------------------------------------------- |
| `fs::read_to_json`, features `builtins-fs` and `serde-json`              | the settings file of each request            |
| `export`, feature `macros`, through `offload` of wasm-direct-http        | the route of the guest under the gateway     |
| `path::PathBuf`                                                          | the root of the asset volume                 |
| `fs::read` of the row file, through `Stat::of` of wasm-direct-fs         | the blob of each download                    |
| `fs::read` of each row file, `fs::File::open` with `read_only()`         | the contents and the name of each blob       |
| `serde::BytesDeserialize`, `serde::BytesSerialize`, feature `serde-json` | the WinGet manifest row and every answer     |
| `RuntimeBuilder::try_default()`, `build_local()`, `block_on`             | the mod-local cases on the eDMA runtime      |

## Principles kept

- One struct per mod; the crate root exposes the `blobs`, `catalog`,
  `downloads`, `site` and `winget` mods alone, and the route function stays
  private to the root.
- `#![no_std]` with `alloc` and `core` alone.
- The dependencies: wasm-direct-core with the features `alloc`,
  `builtins-fs`, `macros` and `serde-json`, wasm-direct-http with `macros`,
  the rebuilt wasm-direct-console, wasm-direct-fs and wasm-direct-static,
  and serde with `derive` and serde_json with `raw_value` for the JSON of the
  WinGet REST source: the codec of wasm-direct-core reads and writes through
  them, and `RawValue` carries each data section of the row into its answer
  without a parse of its contents. Zero other crates.
- Zero Mutex, RwLock or spin: `cargo tree -p wasm-direct-webui -e normal`
  lists zero spin on x86_64 Linux and on x86_64 Windows.
- The guest holds zero tasks, timers or loops: the gateway calls it on a
  request, and a deployment at rest spends zero CPU on it.
- Every literal in `consts.rs`; a `교시` comment carries the order of each
  implementation; the style of wasm-direct-core in every line; rustfmt and
  clippy clean.
- Each mod stands frozen after its review: its files and its directory carry
  zero write bits.

## Case run

| Stage                                                                    | Answer        |
| ------------------------------------------------------------------------ | ------------- |
| rustfmt                                                                  | clean         |
| clippy `-D warnings`, x86_64-unknown-linux-gnu                           | clean         |
| clippy `-D warnings`, x86_64-pc-windows-msvc, `-Zbuild-std=core,alloc`   | clean         |
| mod-local cases, x86_64-unknown-linux-gnu, io_uring eDMA kind            | 5 passed      |
| spin in the normal dependency tree, x86_64 Linux and x86_64 Windows      | 0 and 0       |
| PolyASM guest, polyasm32-unknown-unknown, LLVM back end                  | 2,232,076 B   |

## Review

- `catalog`: the case writes `downloads/b.deb` and `downloads/a.winget`
  into a release store through the Write command of wasm-direct-fs, serves
  it on loopback and removes it after. `/downloads/` answers `200` with
  `access-control-allow-origin: *` and `["a.winget","b.deb"]`, the byte
  order of the names whatever the order of the writes; the catalog of an
  absent store answers `404`. The child directory `blobs` stays outside the
  array, since the array holds the files alone, and staged rows stay outside
  the `Listing`. The JSON codec of wasm-direct-core escapes every name, and
  the release step accepts letters, digits, `.`, `_` and `-` alone. The root
  sends `/downloads/` exactly to `Catalog`, so every single name after it
  keeps `Downloads`. The catalog names zero origin and zero file.
- `winget`: the case writes a WinGet manifest row into a release store and
  sends seven requests over one connection: the information answers `200`
  with its section; a search with an `Exact` filter on the identifier and a
  search with a `Substring` query of `pond` answer `200` with the package; a
  query of `python` answers `204`; the manifest of `HoKim.DataPond` answers
  `200` and the manifest of `Other` `204`; another endpoint answers `404`.
  The `_instruction` key of the row stays outside the read form. A search
  body outside the JSON form, and a row outside it, answer the error of the
  codec. The query string of a manifest request stands outside the path, so
  every version of the row answers. A field of a filter that the row lacks
  misses.
- `blobs`: the case writes `downloads/a.winget` with `abc`, carried in its
  row, and `downloads/b.deb` with 5,000 bytes, which land in the object file
  of their key, serves the store on loopback and removes it after. The carried
  blob answers `200` with `attachment; filename="a.winget"` and `abc`; the
  object blob answers `200` with `attachment; filename="b.deb"` and its 5,000
  bytes through the splice; a key of 64 zeros and a path without the blob
  suffix answer `404`. The key meets only the keys of the rows, and the
  object path comes from the key of the found row alone, so a `..` or a
  separator in the request path reaches zero files. The child directory
  `blobs` stays outside the scan, since the scan reads files alone. A store
  without the `downloads` directory answers `404`. Two downloads of the same
  contents share one key, and the first in byte order names the file. The
  release store holds the names that the release step accepts, letters,
  digits, `.`, `_` and `-`, so the quoted name stands as one header value.
- `downloads`: the case writes `downloads/a.winget` with the contents `abc`
  into a release store through the Write command of wasm-direct-fs, serves it
  through an `HttpServer` and an `HttpClient` of wasm-direct-http on
  loopback, and removes the store through its Delete command. The download
  answers `307` to `/downloads/blobs/ba7816bf...20015ad.blob`, the SHA-256 of
  `abc`, `manifest.json` answers `200` with `[]`, and an absent name and an
  absent document answer `404`. The root sends only a single name
  after `/downloads/` to `Downloads`, so `/downloads/blobs/<blob>` keeps the
  site and answers zero redirection to itself. A `.`, `..` or empty name
  meets the invalid input of `Name::new` of wasm-direct-fs and answers
  `404`, and a NUL byte or a name over 240 bytes the same. The query string
  stands outside the request path. A store that the deployment names at an
  absent directory answers `404` for every download. The location stays a
  path of the same origin, so the code names zero origin.
- `site`: the case serves the directory of the crate itself through an
  `HttpServer` and an `HttpClient` of wasm-direct-http on loopback, one
  connection for four requests. The console form answers `/` with its page
  and a file path with that file; an absent name answers `404`; the release
  form, with an empty page, answers `/` with its installation script. A query
  string after `/` keeps the index, since the request path stands without it.
  A deployment that names neither a page nor a script answers `/` with the
  `404` of the root directory. Every other path keeps the rules of
  `Directory::send`: dot segments, NUL bytes, directories and absent names
  answer `404`.
