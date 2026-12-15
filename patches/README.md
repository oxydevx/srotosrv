# Patches

This folder contains all local modifications to `owpengram-android-client` as
unified diffs. The upstream source stays clean; when you update the upstream
repository, re-apply the patches instead of maintaining a forked source tree.

## Layout

- `*.patch` — ordered patches (apply in lexicographic order)
- `apply.sh` — apply all patches to the repo root (Linux/macOS)
- `apply.ps1` — same for Windows PowerShell

## Apply

From this `patches/` directory:

```bash
./apply.sh
```

Or manually from the repo root:

```bash
cd /path/to/owpengram-android-client
for p in patches/[0-9]*.patch; do
  patch -p1 < "$p"
done
```

With git (from repo root):

```bash
git apply patches/[0-9]*.patch
```

## Updating upstream

```bash
cd /path/to/owpengram-android-client
# reset to clean upstream (or re-clone)
git checkout .
git clean -fd
git pull
# re-apply
./patches/apply.sh
```

## Patches

| Patch | Purpose |
|---|---|
| `0001-sroto-proxy-type.patch` | Adds `SROTO` proxy/transport type to `ProxySettings` (Java) so SRoto gateway can be configured in-app |
| `0002-sroto-native-bridge.patch` | Adds a native SRoto JNI bridge skeleton (`TMessagesProj/jni/sroto_bridge.*`) and wires it into CMake for the SRoto MTProto tunnel |
| `0003-github-actions-build-apk.patch` | Adds a GitHub Actions workflow that builds the APK (debug/release) |

## SRoto MTProto server

The companion server lives in `../sroto-mtproto-server/` (next to this repo in the workspace).
It accepts SRoto connections and relays them to Telegram DCs (MTProto-over-SRoto transport).
