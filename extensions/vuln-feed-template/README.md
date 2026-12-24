# OxyTalon vulnerability feed

Newer vulnerability data for [OxyTalon](https://github.com/jkobierczynski/oxytalon),
built every day from public advisories.

## Use it

```sh
oxytalon vuln feed add https://raw.githubusercontent.com/OWNER/REPO/feed --key ROOT_KEY
oxytalon vuln feed updates on      # read it once a day; off by default
```

The root key of this feed is `ROOT_KEY`. Compare it with the one in OxyTalon's
own documentation before you accept it.

Without a network, take a copy of the branch `feed` along and give its folder
instead of the address.

## What it is

Data only: advisories, and patterns that recognise products. It cannot carry
code or a check that sends anything. OxyTalon tells the feed's server nothing
about what you test, and compares the versions on your own computer.

A vulnerable version is **not** a confirmed vulnerability. OxyTalon reports a
version found here as Low at most, whatever the score of the advisory.

Where the data comes from, and under which licence, is in [NOTICE.md](NOTICE.md).
Report a wrong advisory to the database it comes from; its number starts with
that name (`GHSA-`, `PYSEC-`, `BIT-`).

Notes for the person who keeps this feed are in [KEEPING.md](KEEPING.md).
