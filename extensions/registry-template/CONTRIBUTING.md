# List an extension

1. Build it and try it (`oxytalon ext install DIR`). How to write one:
   [the extension SDK](https://github.com/jkobierczynski/oxytalon/blob/main/docs/EXTENSION_SDK.md).
2. Copy the bundle to `extensions/<id>/<version>/`: the manifest, the
   component, and nothing else.
3. Sign it with your own key. Keep that key: only bundles signed with it can
   update your extension later.

   ```sh
   oxytalon ext keygen --out my-key.pem      # once; never commit this file
   oxytalon ext sign extensions/<id>/<version> --key my-key.pem --publisher "Your name"
   ```
4. Check it, as the pull request will:

   ```sh
   oxytalon ext registry check .
   ```
5. Open a pull request with that directory only. Do not touch
   `oxytalon-registry.index`: the keeper signs a new one after merging.

## Rules

* A published version never changes. A fix is a new version.
* Ask only for the permissions you use, and say in the pull request why each
  one is needed.
* Link the source code. Say how to build the component from it.
* Use a name of your own. Do not pass for another publisher or extension.
* No exploitation frameworks, command and control or post-exploitation tools,
  and nothing that sends what it sees to somebody without saying so.

The first time, show that the key is yours: put its fingerprint
(`oxytalon ext verify DIR`) in your project's own repository or website, and
link it from the pull request.
