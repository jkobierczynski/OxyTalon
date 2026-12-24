# Keeping this feed

Two keys. The **root key** is what people accept when they add the feed. It
stays on your own computer, never in GitHub, with a copy somewhere safe: it
cannot be replaced without everybody adding the feed again. The **feed key** is
a secret of this repository and signs every day. It works only with a
certificate from the root key, for at most 90 days, so a stolen feed key stops
working by itself.

## Once

1. Create a **public** repository from these files.
2. On your own computer, outside the repository:

   ```sh
   oxytalon vuln feed keygen --out root.pem
   ```

3. Put `OWNER/REPO` and the public key it printed into `README.md`.
4. Settings > Rules: protect `main` (pull requests only, no force push). Leave
   the branch `feed` alone: the workflow replaces it every day.
5. Settings > Environments: make one named `feed`, and let only `main` deploy
   to it.
6. Do the steps under "Every 90 days".
7. Actions > Feed > Run workflow. The branch `feed` appears.

## Every 90 days

On your own computer:

```sh
oxytalon vuln feed keygen --out feed.pem
oxytalon vuln feed certify FEED_PUBLIC_KEY --root-key root.pem --out feed.cert
```

1. Put the contents of `feed.pem` into the secret `FEED_KEY` of the
   environment `feed`, then delete the file.
2. Commit `feed.cert` to `main`. It is not a secret.

From two weeks before the certificate ends, the workflow still publishes but
fails, so that GitHub writes to you. After it ends, OxyTalon keeps the data it
has and says that the feed is no longer valid.

## A feed key that got out

Make a new pair and certificate as above at once. A client that has read a feed
under the newer certificate takes no older one any more; one that has not may
accept what the thief signs until the old certificate ends.

## When the workflow fails

* **"a source has probably failed"**: a file lost more than a fifth of its
  advisories. Nothing was published. If it is right, run the workflow by hand
  with a larger `max_drop`.
* Anything else: the feed of the day before stays. It is valid for 14 days.

GitHub switches off the schedule of a repository without activity for 60 days,
after writing to you. Renewing the certificate in time also prevents that.

## Updating OxyTalon

`OXYTALON_VERSION` in `.github/workflows/feed.yml` is both the program that signs
and the version whose builder, product patterns, and ZAP and Retire.js lists
are used. New patterns reach this feed when you raise it.

Raising it does not shut out people on an older OxyTalon: a data format they
cannot read is published as a new kind of file, which they pass over.
