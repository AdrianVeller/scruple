# Orchard publishing

[Orchard](https://github.com/Letdown2491/orchard) is a permissionless Flatpak store. Publishers push their app as an OCI image to a registry they control and sign Nostr events that describe it; Orchard clients verify the signatures and the image digest before installing. These files publish the same Flatpak that `packaging/flatpak/` builds.

## How a release reaches Orchard

1. **Tag pushed.** `release.yml` builds the Flatpak as usual. Its `orchard-upload` job fills the release notes from the matching `<release>` entry in `money.scruple.wallet.metainfo.xml`, turns the build into an Orchard image, pushes it to `ghcr.io/scruple-money/money.scruple.wallet`, and attaches an attested `money.scruple.wallet-linux-x86_64.asset.json` to the draft release. Nothing is signed or announced at this point. Prerelease tags (with a `-`, such as `v0.1.0-rc1`) are skipped, because Orchard's stable channel carries full releases only.
2. **Release published.** `orchard.yml` downloads that asset file from the release, checks its build provenance, fills in the same release notes, checks that the image can be pulled anonymously, and signs the Orchard listing and release with the Scruple publisher key.

Both jobs run only in `scruple-money/scruple`. In forks they are skipped, so a fork never pushes an Orchard image or publishes to Orchard, even if it has a key. A draft that is deleted never appears on Orchard. To announce a release again, or one whose publish failed, run the **Orchard** workflow by hand with its tag.

## One-time setup

1. **Create the publisher key.** It is Scruple's identity on Orchard: it signs every release, and users' clients pin it. Generate a Nostr key offline with tooling you trust, keep a backup, and never paste it into a chat, an agent session or a shell history.
2. **Add it as a secret.** Save the key (nsec or hex) as the `ORCHARD_NSEC` repository secret. `orchard.yml` refuses to run without it.
3. **Make the image public.** GitHub creates new container packages as private. After the first tagged build pushes `money.scruple.wallet`, set the package's visibility to public in the organization's package settings before publishing the release. Otherwise `orchard.yml` stops before signing; make the package public and run the **Orchard** workflow again with the same tag.
4. **Prove the repository.** Commit an `orchard.txt` file to the root of the default branch containing the key's npub on one line. Clients check that file before they show the repository link as verified. It can list several keys, one per line, for a team or a key rotation.

## Files

| File | Purpose |
|---|---|
| `money.scruple.wallet.publish.toml` | Listing and release metadata for `orchard-publish` |
| `description.md` | The listing's long description |
| `assemble-tree.sh` | Builds the app tree from `build-dir`, without debug symbols |
| `set-release-notes.py` | Copies a version's notes from the metainfo into the manifest |

The listing icon is `assets/scruple-icon-1024.png`, since Orchard needs a PNG.

## Trying it locally

After a local Flatpak build (see `packaging/flatpak/README.md`), build `orchard-publish` from the Orchard repository and prepare the image without signing or uploading anything:

```bash
packaging/orchard/assemble-tree.sh build-dir
ORCHARD_PUBLISH_VERSION=0.0.0 orchard-publish packaging/orchard/money.scruple.wallet.publish.toml \
  --prepare --arch linux-x86_64 --out orchard-dist
```

Orchard's [publishing guide](https://github.com/Letdown2491/orchard/blob/main/PUBLISHING.md) covers key rotation and the rest of the protocol.
