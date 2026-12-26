# macOS GeoData snapshot contract

The app constructs a `GeoDataSnapshot` from one published version, uses
`groups()` for selection and calls `validate(_:)` on the final profile.
Encode the returned descriptor as JSON data in the `geodata_descriptor`
start option. It carries the manifest UUID as `version` and lowercase
SHA-256 digests in `geoIPHash`, `geoSiteHash` and `profileHash`. Send the
exact validated profile bytes. These digests bind the content of an attempt.

The provider reads the pinned files from its Application Support directory
under `Bimeron/GeoData/<sha256>/<kind>.dat`. It never reads `current.json`.
Both nonempty files are required, with a 64 MiB limit per file. The
extension and GUI may resolve Application Support to different
containers. Verify access from the signed development extension on the
native bench. Unavailable or invalid data fails startup with Bimeron error 11.

`GeoDataSnapshot.prepare` owns the buffers, checks the descriptor and
validates before C00 consumes the enrollment ticket. Core creation uses
those same buffers after C00 admits the attempt. A zero handle follows the
existing C00 failure path. Ordinary profiles omit the descriptor and use
`RLCreate`.

Run `bash apple/Tests/GeoData/run.sh` on macOS. The mock rule accepts IP
fixture 1 and rejects fixture 2. The timing and RSS include the fixture
process and exclude compilation. On the approved native bench, compare plain
and paired starts with the same profile settings, record dataset sizes,
extension peak memory and elapsed time from startTunnel to completion.
Verify denied extension access separately from GUI access.
