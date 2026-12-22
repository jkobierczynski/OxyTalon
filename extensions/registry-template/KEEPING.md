# Keeping this registry

The index is signed with a key that is not in this repository. Whoever can
merge here can therefore not change what projects see until you sign it, and
that is the point: keep the key on your own computer, with a copy somewhere
safe. It cannot be replaced without everybody adding the registry again.

## Once

1. Create a **public** repository from these files.
2. `oxytalon ext keygen --out ../registry.pem`, outside the repository.
3. Put `OWNER/REPO` and the public key it printed into `README.md`.
4. Settings > General: switch on **Discussions**. Under Discussions, make a
   category **Extensions** of the format **Announcement**, so that only
   maintainers open discussions there and everybody can react and comment.
5. Settings > Rules: protect `main` (pull requests only, no force push, the
   check `bundles` required), with yourself allowed to bypass.
6. Settings > Actions: ask for approval before running workflows of outside
   contributors.
7. Sign the first index:

   ```sh
   oxytalon ext registry build . --key ../registry.pem --name "OxyTalon extensions"
   ```

## A submission

The check `bundles` says whether the bundles are signed, match their
manifests and leave what was published alone, and lists what the next index
would change. It cannot say whether an extension is honest. Look at:

* **NEW PUBLISHER**: is it who they say? Compare the fingerprint with the one
  they published elsewhere.
* **NEW PERMISSIONS**, and permissions the description does not explain.
* Names close to those of a known extension or publisher.
* Changes outside `extensions/`: a pull request that changes
  `.github/` can change the check itself.

## After merging

On your own computer:

```sh
git pull
git fetch origin ratings && git checkout origin/ratings -- ratings.json   # when there are ratings
oxytalon ext registry build . --key ../registry.pem --ratings ratings.json
```

`build` makes the same checks and prints what you are signing for. Read it,
then commit `oxytalon-registry.index` and `ratings.json` and push.

Do this at least every 90 days (`--valid-days`), also when nothing changed:
projects refuse an expired index.

## A version nobody should use

```sh
oxytalon ext registry build . --key ../registry.pem --withdraw 'some-id@1.2.0=sends cookies to its author'
```

It stops in the projects that have it, at their next check. Do not just
delete the files: then nobody is told.

## Updating OxyTalon

The version the check uses is `OXYTALON_VERSION` in
`.github/workflows/check.yml`.
